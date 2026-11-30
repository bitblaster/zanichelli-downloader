import { request } from "./http.js";

// Login through Zaino Digitale (the AIE single sign-on). The flow is a chain of
// redirects and HTML forms that a browser would follow on its own:
//
//   my.zanichelli.it/zaino-digitale/entra
//     -> my.zainodigitale.it (WSO2, OAuth2) -> picks the SAML authenticator via JS
//     -> login.zainodigitale.it (Shibboleth) -> localStorage check, then j_username/j_password
//     -> auto-submitted SAMLResponse back to my.zainodigitale.it
//     -> my.zanichelli.it/zaino-digitale/entra?code=... which sets the IDP session cookie
//
// So we play the browser: keep a cookie jar, follow redirects and submit forms.

const ENTRY_URL = "https://my.zanichelli.it/zaino-digitale/entra";
// the cookies sent to the catalog are the ones the dashboard would get
const CATALOG_URL = new URL("https://api-catalogo.zanichelli.it/");
const MAX_STEPS = 40;

export async function loginZainoDigitale(username, password) {
	const jar = new CookieJar();
	let url = new URL(ENTRY_URL);
	let options = { method: "GET" };
	let credentialsSent = false;
	let leftZanichelli = false;

	for (let step = 0; step < MAX_STEPS; step++) {
		const res = await jarRequest(jar, url, options);

		if (res.status >= 300 && res.status < 400 && res.headers.get("location")) {
			const keepMethod = res.status == 307 || res.status == 308;
			url = new URL(res.headers.get("location"), url);
			if (!keepMethod) options = { method: "GET" };
			continue;
		}

		const isZanichelli = isZanichelliHost(url.host);
		if (!isZanichelli) leftZanichelli = true;

		if (!res.ok) throw new Error(`Zaino Digitale login failed at ${url.origin}${url.pathname} (status ${res.status})`);

		// back on Zanichelli after the round trip through Zaino Digitale: we're in
		if (isZanichelli && leftZanichelli) break;

		const html = await res.text();
		const forms = parseForms(html);

		// WSO2 picks the federated authenticator with a bit of JS instead of a redirect
		const authenticator = html.match(/handleNoDomain\(\s*'([^']+)'\s*,\s*'([^']+)'\s*\)/);
		if (authenticator && !forms.some((form) => form.fields.has("username"))) {
			const next = new URL("../commonauth", url);
			next.searchParams.set("idp", authenticator[1]);
			next.searchParams.set("authenticator", authenticator[2]);
			next.searchParams.set("sessionDataKey", url.searchParams.get("sessionDataKey") ?? "");
			url = next;
			options = { method: "GET" };
			continue;
		}

		const loginForm = forms.find((form) => form.fields.has("j_username"));
		if (loginForm) {
			if (credentialsSent) {
				console.log("Error: Zaino Digitale email and/or password are not correct.");
				process.exit(1);
			}
			loginForm.fields.set("j_username", username);
			loginForm.fields.set("j_password", password);
			credentialsSent = true;
		}

		// WSO2's consent page submits "deny" unless a button's JS flips it
		const consentForm = forms.find((form) => form.fields.has("consent"));
		if (consentForm) consentForm.fields.set("consent", "approve");

		// Shibboleth's localStorage probe: say we don't support it, it's fine
		const storageForm = forms.find((form) => form.fields.has("shib_idp_ls_supported"));
		if (storageForm) {
			for (const name of storageForm.fields.keys())
				if (name.startsWith("shib_idp_ls_success.")) storageForm.fields.set(name, "false");
			storageForm.fields.set("shib_idp_ls_supported", "false");
		}

		// anything else with a single form (SAMLResponse, attribute release) just gets submitted
		const form = loginForm || consentForm || storageForm || (forms.length == 1 ? forms[0] : null);
		if (!form) throw new Error(`Unexpected page during the Zaino Digitale login: ${url.origin}${url.pathname}`);

		const action = new URL(form.action || url.href, url);
		const body = new URLSearchParams([...form.fields]).toString();
		if (form.method == "post") {
			options = {
				method: "POST",
				headers: { "content-type": "application/x-www-form-urlencoded" },
				body,
			};
		} else {
			action.search = body;
			options = { method: "GET" };
		}
		url = action;
	}

	const cookie = jar.header(CATALOG_URL);
	if (!leftZanichelli || !cookie) throw new Error("The Zaino Digitale login didn't complete, no session cookie was set");

	return { cookie, jar };
}

function isZanichelliHost(host) {
	return host == "zanichelli.it" || host.endsWith(".zanichelli.it");
}

export async function jarRequest(jar, url, { headers = {}, ...options }) {
	const cookie = jar.header(url);
	const res = await request(url.href, {
		...options,
		redirect: "manual",
		headers: { ...headers, ...(cookie ? { cookie } : {}) },
	});
	jar.store(url, res.headers.raw()["set-cookie"] || []);
	return res;
}

// Just enough of RFC 6265 to get through the login: domain, path and expiry
export class CookieJar {
	cookies = new Map();

	store(url, setCookieHeaders) {
		for (const header of setCookieHeaders) {
			const [pair, ...attributes] = header.split(";");
			const separator = pair.indexOf("=");
			if (separator < 1) continue;

			const cookie = {
				name: pair.slice(0, separator).trim(),
				value: pair.slice(separator + 1).trim(),
				domain: url.hostname,
				hostOnly: true,
				path: defaultPath(url),
				expired: false,
			};

			for (const attribute of attributes) {
				const [rawKey, ...rest] = attribute.split("=");
				const key = rawKey.trim().toLowerCase();
				const value = rest.join("=").trim();
				if (key == "domain" && value) {
					cookie.domain = value.replace(/^\./, "").toLowerCase();
					cookie.hostOnly = false;
				} else if (key == "path" && value.startsWith("/")) {
					cookie.path = value;
				} else if (key == "max-age") {
					cookie.expired = parseInt(value) <= 0;
				} else if (key == "expires") {
					const date = Date.parse(value);
					if (!isNaN(date)) cookie.expired = date <= Date.now();
				}
			}

			const id = `${cookie.domain};${cookie.path};${cookie.name}`;
			if (cookie.expired) this.cookies.delete(id);
			else this.cookies.set(id, cookie);
		}
	}

	header(url) {
		const host = url.hostname.toLowerCase();
		return [...this.cookies.values()]
			.filter((cookie) =>
				cookie.hostOnly ? host == cookie.domain : host == cookie.domain || host.endsWith(`.${cookie.domain}`)
			)
			.filter((cookie) => pathMatches(url.pathname, cookie.path))
			.sort((a, b) => b.path.length - a.path.length)
			.map((cookie) => `${cookie.name}=${cookie.value}`)
			.join("; ");
	}
}

function defaultPath(url) {
	const path = url.pathname;
	if (!path.startsWith("/") || path.lastIndexOf("/") == 0) return "/";
	return path.slice(0, path.lastIndexOf("/"));
}

function pathMatches(requestPath, cookiePath) {
	if (requestPath == cookiePath) return true;
	if (!requestPath.startsWith(cookiePath)) return false;
	return cookiePath.endsWith("/") || requestPath[cookiePath.length] == "/";
}

// The pages involved are simple and machine generated, regexes are enough
function parseForms(html) {
	const forms = [];
	for (const [, formAttributes, content] of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
		const attributes = parseAttributes(formAttributes);
		const fields = new Map();

		for (const [, inputAttributes] of content.matchAll(/<input\b([^>]*)>/gi)) {
			const input = parseAttributes(inputAttributes);
			if (!input.name) continue;
			const type = (input.type || "text").toLowerCase();
			if (type == "submit" || type == "button" || type == "image" || type == "reset") continue;
			if ((type == "checkbox" || type == "radio") && !("checked" in input)) continue;
			fields.set(input.name, input.value ?? (type == "checkbox" || type == "radio" ? "on" : ""));
		}

		// the submit button's name is how Shibboleth knows what to do (_eventId_proceed)
		const submit =
			content.match(/<button\b([^>]*)>/i) || content.match(/<input\b([^>]*type\s*=\s*["']?submit[^>]*)>/i);
		if (submit) {
			const button = parseAttributes(submit[1]);
			if (button.name && !fields.has(button.name)) fields.set(button.name, button.value ?? "");
		}

		forms.push({
			action: attributes.action,
			method: (attributes.method || "get").toLowerCase(),
			fields,
		});
	}
	return forms;
}

function parseAttributes(source) {
	const attributes = {};
	for (const [, name, doubleQuoted, singleQuoted, unquoted] of source.matchAll(
		/([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g
	)) {
		attributes[name.toLowerCase()] = decodeEntities(doubleQuoted ?? singleQuoted ?? unquoted ?? "");
	}
	return attributes;
}

// Shibboleth escapes the SAMLResponse (e.g. "=" becomes "&#x3d;")
function decodeEntities(text) {
	const named = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " " };
	return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (entity, code) => {
		if (code[0] == "#")
			return String.fromCodePoint(code[1].toLowerCase() == "x" ? parseInt(code.slice(2), 16) : parseInt(code.slice(1)));
		return named[code.toLowerCase()] ?? entity;
	});
}
