import yargs from "yargs";
import { login, fetchUser, fetchBooks } from "./src/auth.js";
import { request } from "./src/http.js";
import { downloadKitabooBook } from "./src/kitaboo.js";
import { downloadBookTabBook } from "./src/booktab.js";
import { loginZainoDigitale } from "./src/zaino.js";
import { loadSession, saveSession, clearSession, checkSession } from "./src/session.js";
import { ask } from "./src/prompts.js";

const argv = yargs(process.argv.slice(2))
	.option("zaino", {
		alias: "z",
		type: "boolean",
		description: "Log in with a Zaino Digitale account instead of a myZanichelli one",
	})
	.option("username", {
		alias: "u",
		type: "string",
		description: "Username(email)",
	})
	.option("password", {
		alias: "p",
		type: "string",
		description: "Password",
	})
	.option("fresh-login", {
		alias: "f",
		type: "boolean",
		description: "Ignore the saved session and log in again",
	})
	.option("save-session", {
		type: "boolean",
		default: true,
		description: "Save the session so the next run doesn't need to log in (--no-save-session to disable)",
	})
	.option("isbn", {
		alias: "i",
		type: "string",
		description: "ISBN",
	})
	.option("booktab-isbn", {
		alias: "b",
		type: "string",
		description: "Overwrite the booktab ISBN (which is different from the normal ISBN)",
	})
	.help()
	.alias("help", "h")
	.argv;

async function main() {
	const { cookie, user } = await getSession();
	console.log(`Logged in as: ${user.firstName} ${user.lastName}`);

	console.log("Fetching available books...");

	const books = await fetchBooks(cookie);

	if (Object.keys(books).length == 0) {
		console.log("No books found");
		return;
	}

	console.log("Available books:");
	console.table(books, ["title"]);

	let isbn = argv.isbn;

	while (!books[isbn]) {
		if (isbn) console.log(`No book with ISBN ${isbn} in the list above, try another one.`);
		isbn = ask("ISBN: ");
	}

	console.log("Detecting reader...");

	const redirect = await request(books[isbn].ereader_url, { headers: { cookie }, redirect: "manual" });
	const location = redirect.headers.get("location");

	if (!location) throw new Error("The reader didn't redirect anywhere, the book may not be downloadable");

	const readerHost = new URL(location).host;
	if (readerHost == "web-booktab.zanichelli.it") {
		console.log("BookTab book detected");
		await downloadBookTabBook(books[isbn].ereader_url, cookie, argv["booktab-isbn"]);
	} else if (readerHost == "webreader.zanichelli.it") {
		console.log("Kitaboo book detected");
		await downloadKitabooBook(new URL(location));
	} else {
		const { pathname } = new URL(location);
		throw new Error(`The reader link redirected to an unexpected page (${readerHost}${pathname}), the session may not be valid for the reader`);
	}
}

async function getSession() {
	let saved = argv["fresh-login"] ? null : loadSession();
	// a different account or login method on the command line means a new login
	if (saved && argv.username && argv.username != saved.username) saved = null;
	if (saved && argv.zaino !== undefined && argv.zaino != saved.zaino) saved = null;

	if (saved) {
		console.log("Checking the saved session...");
		const user = await checkSession(saved.cookie);
		if (user) return { cookie: saved.cookie, user };
		console.log("The saved session has expired, logging in again");
		clearSession();
	}

	let zaino = argv.zaino;
	while (zaino === undefined) {
		const method = argv.username ? "1" : ask("Log in with (1) myZanichelli or (2) Zaino Digitale? ");
		if (method == "1") zaino = false;
		else if (method == "2") zaino = true;
	}

	const username = argv.username || ask(zaino ? "Zaino Digitale email: " : "Username(email): ");
	const password = argv.password || ask("Password: ");

	console.log(zaino ? "Logging in through Zaino Digitale..." : "Logging in...");

	const { cookie } = zaino ? await loginZainoDigitale(username, password) : await login(username, password);
	const user = await fetchUser(cookie);

	if (argv["save-session"]) saveSession({ zaino, username, cookie });
	else clearSession();

	return { cookie, user };
}

main();
