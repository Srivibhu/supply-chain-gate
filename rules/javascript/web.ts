app.get("/a", async (req, res) => {
  // ruleid: js-sql-injection
  await db.query(`SELECT * FROM u WHERE n = '${req.query.name}'`);
  const q = "SELECT * FROM u WHERE n = '" + req.body.name + "'";
  // ruleid: js-sql-injection
  await db.query(q);
  // ok: js-sql-injection
  await db.query("SELECT * FROM u WHERE n = $1", [req.query.name]);
  // ok: js-sql-injection
  await db.query(`SELECT * FROM u LIMIT ${parseInt(req.query.n)}`);
  // ruleid: js-command-injection
  exec("ping " + req.query.host);
  // ok: js-command-injection
  execFile("ping", [req.query.host]);
  // ok: js-command-injection
  const m = /a/.exec(req.query.host);
  // ruleid: js-code-injection
  eval(req.body.expr);
  // ok: js-code-injection
  eval("1 + 1");
  // ruleid: js-html-injection
  res.send(`<h1>${req.query.name}</h1>`);
  // ok: js-html-injection
  res.send(`<h1>${escapeHtml(req.query.name)}</h1>`);
  // ok: js-html-injection
  res.json({ name: req.query.name });
  // ruleid: js-path-traversal
  fs.readFileSync("/data/" + req.params.file);
  // ok: js-path-traversal
  fs.readFileSync("/data/" + path.basename(req.params.file));
  // ruleid: js-ssrf
  await fetch(req.query.url);
  // ok: js-ssrf
  await fetch(`https://api.example.com/search?q=${req.query.q}`);
  // ruleid: js-open-redirect
  res.redirect(req.query.next);
  // ok: js-open-redirect
  res.redirect("/home");
});

export async function GET(request: Request) {
  const url = new URL(request.url);
  // ruleid: js-ssrf
  return fetch(url.searchParams.get("u")!);
}

// ruleid: js-known-default-signing-key
const A = process.env.JWT_SECRET || "dev-secret";
// ok: js-known-default-signing-key
const B = process.env.JWT_SECRET;
// ok: js-known-default-signing-key
const C = process.env.PORT || "3000";
// ruleid: js-hardcoded-jwt-secret
jwt.sign({ id: 1 }, "changeme");
// ok: js-hardcoded-jwt-secret
jwt.sign({ id: 1 }, A);
// ruleid: js-tls-verification-off
new https.Agent({ rejectUnauthorized: false });
// ok: js-tls-verification-off
new https.Agent({ keepAlive: true });
