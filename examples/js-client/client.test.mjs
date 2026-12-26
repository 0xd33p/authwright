// Runs the official better-auth client against the example application.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { fileURLToPath } from "node:url";

import { apiKeyClient } from "@better-auth/api-key/client";
import { createAuthClient } from "better-auth/client";
import { adminClient } from "better-auth/client/plugins";

const root = fileURLToPath(new URL("../..", import.meta.url));
const user = { name: "Ada", email: "ada@example.com", password: "password123" };
const cookies = new Map();

let server;
let directory;
let baseURL;
let client;
let log = "";

// Node's fetch does not store cookies or send `Origin`, so this does what a browser would.
async function browserFetch(url, options = {}) {
  const headers = new Headers(options.headers);
  const method = (options.method ?? "GET").toUpperCase();
  if (method !== "GET" && !headers.has("origin")) headers.set("origin", baseURL);
  if (cookies.size) {
    headers.set("cookie", [...cookies].map(([name, value]) => `${name}=${value}`).join("; "));
  }
  const response = await fetch(url, { ...options, headers });
  for (const cookie of response.headers.getSetCookie()) {
    const [pair, ...attributes] = cookie.split(";");
    const name = pair.slice(0, pair.indexOf("="));
    const value = pair.slice(pair.indexOf("=") + 1);
    const expired = attributes.some((item) => item.trim().toLowerCase() === "max-age=0");
    if (expired) cookies.delete(name);
    else cookies.set(name, value);
  }
  return response;
}

const protectedStatus = async () => (await browserFetch(`${baseURL}/me`)).status;

async function freePort() {
  const probe = createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const { port } = probe.address();
  probe.close();
  await once(probe, "close");
  return port;
}

before(async () => {
  directory = await mkdtemp(join(tmpdir(), "authwright-"));
  const port = await freePort();
  baseURL = `http://127.0.0.1:${port}`;
  server = spawn(
    "uv",
    ["run", "--locked", "uvicorn", "fake_google:app", "--app-dir", "examples/js-client", "--port", `${port}`],
    {
      cwd: root,
      detached: true, // Its own process group, so `after` can stop uv and uvicorn together.
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        ...process.env,
        AUTHWRIGHT_SECRET: randomBytes(32).toString("base64"),
        BASE_URL: baseURL,
        DATABASE_URL: `sqlite+aiosqlite:///${join(directory, "example.db")}`,
      },
    },
  );
  server.stdout.on("data", (chunk) => (log += chunk));
  server.stderr.on("data", (chunk) => (log += chunk));
  client = createAuthClient({
    baseURL,
    fetchOptions: { customFetchImpl: browserFetch },
    plugins: [apiKeyClient(), adminClient()],
  });

  for (let attempt = 0; attempt < 300 && server.exitCode === null; attempt++) {
    try {
      if ((await fetch(`${baseURL}/api/auth/get-session`)).ok) return;
    } catch {
      // Not listening yet.
    }
    await sleep(100);
  }
  throw new Error(`The example application did not start.\n${log}`);
});

after(async () => {
  if (server && server.exitCode === null) {
    process.kill(-server.pid, "SIGTERM");
    await once(server, "exit");
  }
  if (directory) await rm(directory, { recursive: true, force: true });
});

test("sign-up signs the user in", async () => {
  assert.equal(await protectedStatus(), 401);

  const { data, error } = await client.signUp.email(user);

  assert.equal(error, null);
  assert.equal(data.user.email, user.email);
  assert.equal(await protectedStatus(), 200);
  assert.ok((await client.getSession()).data.user.createdAt instanceof Date);
});

test("the emailed link verifies the address", async () => {
  // The example application prints the link instead of sending it.
  let link;
  for (let attempt = 0; attempt < 100 && !link; attempt++) {
    link = log.match(/Verify ada@example\.com: (\S+)/)?.[1];
    if (!link) await sleep(20);
  }
  assert.ok(link, log);
  assert.equal((await client.getSession()).data.user.emailVerified, false);

  const token = new URL(link).searchParams.get("token");
  const { error } = await client.verifyEmail({ query: { token } });

  assert.equal(error, null);
  assert.equal((await client.getSession()).data.user.emailVerified, true);
  const again = await client.sendVerificationEmail({ email: user.email });
  assert.equal(again.error.code, "EMAIL_ALREADY_VERIFIED");
});

test("the same email cannot sign up twice", async () => {
  const { error } = await client.signUp.email(user);

  assert.equal(error.status, 422);
  assert.match(error.code, /^USER_ALREADY_EXISTS/);
});

test("another site cannot sign the user out", async () => {
  const { error } = await client.signOut({
    fetchOptions: { headers: { origin: "https://evil.example" } },
  });

  assert.equal(error.status, 403);
  assert.equal(error.code, "INVALID_ORIGIN");
  assert.equal(await protectedStatus(), 200);
});

test("sign-out ends the session", async () => {
  const { data, error } = await client.signOut();

  assert.equal(error, null);
  assert.equal(data.success, true);
  assert.equal(await protectedStatus(), 401);
  assert.equal((await client.getSession()).data, null);
});

test("a wrong password is refused", async () => {
  const { error } = await client.signIn.email({ email: user.email, password: "wrong-password" });

  assert.equal(error.status, 401);
  assert.equal(error.code, "INVALID_EMAIL_OR_PASSWORD");
  assert.equal(await protectedStatus(), 401);
});

test("sign-in restores access", async () => {
  const { data, error } = await client.signIn.email({ email: user.email, password: user.password });

  assert.equal(error, null);
  assert.equal(data.user.email, user.email);
  assert.equal(await protectedStatus(), 200);
  assert.equal((await client.getSession()).data.user.email, user.email);
});

test("sessions can be listed and revoked", async () => {
  cookies.clear(); // Another device signs in.
  await client.signIn.email({ email: user.email, password: user.password });
  const { data: current } = await client.getSession();
  const { data: sessions } = await client.listSessions();
  assert.equal(sessions.length, 2);

  const other = sessions.find((session) => session.token !== current.session.token);
  assert.equal((await client.revokeSession({ token: other.token })).error, null);
  assert.equal((await client.listSessions()).data.length, 1);

  assert.equal((await client.revokeOtherSessions()).error, null);
  assert.equal((await client.revokeSessions()).error, null);
  assert.equal(await protectedStatus(), 401);
});

test("too many sign-ins are refused", async () => {
  const credentials = { email: user.email, password: "wrong-password" };
  let error;
  for (let attempt = 0; attempt < 4 && error?.status !== 429; attempt++) {
    ({ error } = await client.signIn.email(credentials));
  }

  assert.equal(error.status, 429);
  assert.equal(error.message, "Too many requests. Please try again later.");
});

test("a forgotten password can be reset", async () => {
  const redirectTo = "/new-password";
  assert.equal((await client.requestPasswordReset({ email: user.email, redirectTo })).error, null);
  let link;
  for (let attempt = 0; attempt < 100 && !link; attempt++) {
    link = log.match(/Reset the password of ada@example\.com: (\S+)/)?.[1];
    if (!link) await sleep(20);
  }
  assert.ok(link, log);

  // The link leads to the application's page, which gets the token.
  const opened = await fetch(link, { redirect: "manual" });
  const token = new URL(opened.headers.get("location"), baseURL).searchParams.get("token");
  const newPassword = "a-new-password";
  assert.equal((await client.resetPassword({ newPassword, token })).error, null);
  assert.equal((await client.resetPassword({ newPassword, token })).error.code, "INVALID_TOKEN");

  // Another address, because the test above used up the sign-ins of this one.
  const fetchOptions = { headers: { "x-forwarded-for": "203.0.113.9" } };
  const old = await client.signIn.email({ email: user.email, password: user.password, fetchOptions });
  assert.equal(old.error.code, "INVALID_EMAIL_OR_PASSWORD");
  const fresh = await client.signIn.email({ email: user.email, password: newPassword, fetchOptions });
  assert.equal(fresh.error, null);
});

test("a signed-in user can change the password", async () => {
  // The session of the sign-in in the test above.
  const currentPassword = "a-new-password";
  const wrong = await client.$fetch("/verify-password", { method: "POST", body: { password: "no" } });
  assert.equal(wrong.error.code, "INVALID_PASSWORD");
  const right = await client.$fetch("/verify-password", {
    method: "POST",
    body: { password: currentPassword },
  });
  assert.equal(right.error, null);

  const { data, error } = await client.changePassword({
    currentPassword,
    newPassword: "a-third-password",
    revokeOtherSessions: true,
  });

  assert.equal(error, null);
  assert.ok(data.token);
  assert.equal(await protectedStatus(), 200);
  assert.equal((await client.listSessions()).data.length, 1);
});

test("the profile and the email address can be changed", async () => {
  assert.equal((await client.updateUser({ name: "Ada Lovelace" })).error, null);
  assert.equal((await client.getSession()).data.user.name, "Ada Lovelace");

  const newEmail = "ada@new.example.com";
  assert.equal((await client.changeEmail({ newEmail, callbackURL: "/done" })).error, null);
  let link;
  for (let attempt = 0; attempt < 100 && !link; attempt++) {
    link = log.match(/Verify ada@new\.example\.com: (\S+)/)?.[1];
    if (!link) await sleep(20);
  }
  assert.ok(link, log);
  assert.equal((await client.getSession()).data.user.email, user.email);

  const opened = await fetch(link, { redirect: "manual" });
  assert.equal(opened.headers.get("location"), "/done");
  assert.equal((await client.getSession()).data.user.email, newEmail);
});

test("the account can be deleted", async () => {
  const password = "a-third-password";
  assert.equal((await client.deleteUser({ password: "wrong" })).error.code, "INVALID_PASSWORD");

  assert.equal((await client.deleteUser({ password })).error, null);

  assert.equal((await client.getSession()).data, null);
});

// What Google's consent page does, for the stand-in: send the browser back with a code.
async function approveAtGoogle(address, account) {
  const parameters = new URL(address).searchParams;
  const code = Buffer.from(
    JSON.stringify({
      ...account,
      nonce: parameters.get("nonce"),
      challenge: parameters.get("code_challenge"),
    }),
  ).toString("base64url");
  const callback = new URL(parameters.get("redirect_uri"));
  callback.search = new URLSearchParams({ state: parameters.get("state"), code });
  return browserFetch(callback, { redirect: "manual" });
}

test("a user signs up and signs in with Google", async () => {
  const account = { sub: "google-1", email: "grace@example.com" };
  const userIds = [];
  for (const [round, destination] of [["first", "/welcome"], ["second", "/home"]]) {
    cookies.clear();
    const { data, error } = await client.signIn.social({
      provider: "google",
      callbackURL: "/home",
      newUserCallbackURL: "/welcome",
    });
    assert.equal(error, null);
    assert.equal(data.redirect, true);

    const back = await approveAtGoogle(data.url, account);
    assert.equal(back.status, 302, round);
    assert.equal(back.headers.get("location"), destination, round);
    assert.equal(await protectedStatus(), 200);
    const session = (await client.getSession()).data;
    assert.equal(session.user.email, account.email);
    assert.equal(session.user.emailVerified, true);
    userIds.push(session.user.id);
  }
  assert.equal(userIds[0], userIds[1]);
});

test("a user signs in with GitHub", async () => {
  const google = new Map(cookies);
  cookies.clear();
  const { data, error } = await client.signIn.social({ provider: "github", callbackURL: "/home" });
  assert.equal(error, null);
  assert.ok(data.url.startsWith("https://github.com/login/oauth/authorize?"));

  const back = await approveAtGoogle(data.url, { sub: "42", email: "linus@example.com" });
  assert.equal(back.headers.get("location"), "/home");
  const session = (await client.getSession()).data;
  assert.equal(session.user.email, "linus@example.com");
  assert.equal(session.user.name, "linus");

  cookies.clear();
  for (const [name, value] of google) cookies.set(name, value);
});

test("a user creates, uses and deletes an API key", async () => {
  // The Google user from the test above is still signed in.
  const { data: created, error } = await client.apiKey.create({ name: "CI" });
  assert.equal(error, null);
  assert.ok(created.key.startsWith("example_"));
  assert.ok(created.createdAt instanceof Date);

  // A program sends the key, with no cookie.
  const call = () =>
    fetch(`${baseURL}/api/v1/me`, { headers: { authorization: `Bearer ${created.key}` } });
  const answer = await call();
  assert.equal(answer.status, 200);
  assert.equal((await answer.json()).email, "grace@example.com");

  const { data: list } = await client.apiKey.list();
  assert.equal(list.total, 1);
  assert.equal(list.apiKeys[0].name, "CI");
  assert.equal(list.apiKeys[0].key, undefined);
  assert.ok(list.apiKeys[0].lastRequest);
  const { data: one } = await client.apiKey.get({ query: { id: created.id } });
  assert.equal(one.start, created.key.slice(0, 6));

  const renamed = await client.apiKey.update({ keyId: created.id, name: "deploy" });
  assert.equal(renamed.data.name, "deploy");
  assert.equal((await client.apiKey.delete({ keyId: created.id })).data.success, true);
  assert.equal((await call()).status, 401);
});

test("an admin bans and unbans a user", async () => {
  const password = "password123";
  // Addresses of its own, so that the earlier tests have not used up its rate limits.
  let request = 0;
  const from = () => ({ headers: { "x-forwarded-for": `198.51.100.${++request}` } });
  const target = { name: "Eve", email: "eve@example.com", password };
  const { data: eve } = await client.signUp.email(target, from());
  assert.equal(eve.user.role, "user");

  const boss = { name: "Root", email: "root@example.com", password };
  const { data: root } = await client.signUp.email(boss, from());
  assert.ok((await client.admin.banUser({ userId: eve.user.id })).error);
  const made = await fetch(`${baseURL}/test/make-admin/${root.user.id}`, { method: "POST" });
  assert.equal(made.status, 200);

  const banned = await client.admin.banUser({ userId: eve.user.id, banReason: "spam" });
  assert.equal(banned.error, null);
  assert.equal(banned.data.user.banned, true);
  const refused = await client.signIn.email({ email: target.email, password }, from());
  assert.equal(refused.error.code, "BANNED_USER");

  await client.signIn.email({ email: boss.email, password }, from());
  const role = await client.admin.setRole({ userId: eve.user.id, role: "admin" });
  assert.equal(role.data.user.role, "admin");
  assert.equal((await client.admin.unbanUser({ userId: eve.user.id })).data.user.banned, false);
  assert.equal((await client.signIn.email({ email: target.email, password }, from())).error, null);
});
test("a user lists, unlinks and links sign-in methods", async () => {
  cookies.clear();
  const email = "ken@example.com";
  const from = { headers: { "x-forwarded-for": "198.51.100.200" } };
  await client.signUp.email({ name: "Ken", email, password: "password123" }, from);

  const linked = await client.linkSocial({ provider: "google", callbackURL: "/settings" });
  assert.equal(linked.error, null);
  const back = await approveAtGoogle(linked.data.url, { sub: "google-ken", email });
  assert.equal(back.headers.get("location"), "/settings");

  const { data: accounts } = await client.listAccounts();
  assert.deepEqual(accounts.map((item) => item.providerId), ["credential", "google"]);
  assert.ok(accounts[1].createdAt instanceof Date);
  assert.ok(!JSON.stringify(accounts).includes("password"));

  assert.equal((await client.unlinkAccount({ accountId: accounts[1].id })).error, null);
  const last = await client.unlinkAccount({ accountId: accounts[0].id });
  assert.equal(last.error.code, "FAILED_TO_UNLINK_LAST_ACCOUNT");
});

// Every JavaScript example of the README and the guides, run as written against the example.
async function examplesInTheDocs() {
  const names = await readdir(join(root, "docs"), { recursive: true });
  const pages = ["README.md", ...names.filter((name) => name.endsWith(".md")).map((name) => `docs/${name}`)];
  const found = [];
  for (const page of pages) {
    const text = await readFile(join(root, page), "utf8");
    for (const match of text.matchAll(/^```(?:js|ts|javascript|typescript)\n(.*?)^```$/gms)) {
      const line = text.slice(0, match.index).split("\n").length + 1;
      found.push({ name: `${page}:${line}`, code: match[1] });
    }
  }
  return found;
}

test("the JavaScript examples of the guides work", async (t) => {
  const examples = await examplesInTheDocs();
  assert.ok(examples.length >= 7, "The examples were not found");
  const AsyncFunction = (async () => {}).constructor;

  for (const [index, example] of examples.entries()) {
    await t.test(example.name, async () => {
      // A new user from a new address, so that no example depends on another or meets a limit.
      cookies.clear();
      const headers = { "x-forwarded-for": `192.0.2.${index + 1}` };
      const failures = [];
      const recording = async (url, options = {}) => {
        const sent = new Headers(options.headers);
        sent.set("x-forwarded-for", headers["x-forwarded-for"]);
        const response = await browserFetch(url, { ...options, headers: sent });
        if (response.status >= 400) failures.push((await response.clone().json()).code);
        return response;
      };
      const reader = createAuthClient({
        baseURL,
        fetchOptions: { customFetchImpl: recording },
        plugins: [apiKeyClient(), adminClient()],
      });
      const email = `reader${index}@example.com`;
      const password = "password123";
      assert.equal((await reader.signUp.email({ name: "Reader", email, password })).error, null);

      const names = {
        createAuthClient: () => reader,
        client: reader,
        authClient: reader,
        email,
        password,
        currentPassword: password,
        newPassword: "a-new-password",
        newEmail: `new${index}@example.com`,
        token: "not-a-real-token",
      };
      // The imports and the client are provided here.
      const code = example.code.replace(/^import .*$/gm, "").replace(/^const client = /m, "client = ");
      await new AsyncFunction(...Object.keys(names), code)(...Object.values(names));

      // The token of a reset comes from an email, so this one is refused.
      assert.deepEqual(failures, code.includes("resetPassword") ? ["INVALID_TOKEN"] : []);
    });
  }
});
