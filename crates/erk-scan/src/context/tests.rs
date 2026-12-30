use super::*;
use crate::scan::Scanner;
use crate::{Limits, ScanError};

fn scan(text: &str) -> (String, Vec<&'static str>) {
    let scan = Scanner::default().scan(text.as_bytes()).expect("scans");
    let kinds = scan.report.findings().iter().map(|f| f.kind().name()).collect();
    (crate::report::without_digests(&scan.redacted), kinds)
}

/// `text` redacts to `want` with findings of `kinds`, and redacting the result changes nothing.
#[track_caller]
fn check(text: &str, want: &str, kinds: &[&str]) {
    let (redacted, found) = scan(text);
    assert_eq!(redacted, want, "{text:?}");
    assert_eq!(found, kinds, "{text:?}");
    let once = Scanner::default().scan(text.as_bytes()).expect("scans").redacted;
    let twice = Scanner::default().scan(&once).expect("scans").redacted;
    assert_eq!(String::from_utf8_lossy(&twice), String::from_utf8_lossy(&once), "redacting {text:?} twice changed it");
}

/// `text` has no finding.
#[track_caller]
fn clean(text: &str) {
    let (redacted, kinds) = scan(text);
    assert!(kinds.is_empty(), "{text:?} was a hit: {redacted:?}");
}

const ASSIGN: &str = "secret-assignment";
const ENV: &str = "env-secret";
const JSON: &str = "json-secret";
const YAML: &str = "yaml-secret";
const CONN: &str = "connection-string-password";
const URL: &str = "url-password";
const AUTH: &str = "authorization-header";
const API: &str = "api-key-header";
const COOKIE: &str = "session-cookie";

// --- key=value, key: value ---------------------------------------------------------------------

#[test]
fn a_generic_assignment_keeps_the_key_and_redacts_the_value() {
    let r = "[ERK:secret-assignment]";
    for (text, want) in [
        ("login user=bob password=hunter2 next", format!("login user=bob password={r} next")),
        ("run --password=hunter2 --verbose", format!("run --password={r} --verbose")),
        ("spring.datasource.password = hunter2\n", format!("spring.datasource.password = {r}\n")),
        ("GET /cb?code=1&access_token=abc123def&state=x", format!("GET /cb?code=1&access_token={r}&state=x")),
        ("login failed, password: hunter2\n", format!("login failed, password: {r}\n")),
        ("cfg = {password: \"hunter2\", apiKey: 'k3y-v4lue'}", format!("cfg = {{password: \"{r}\", apiKey: '{r}'}}")),
        ("  $db_pass := hunter2;", format!("  $db_pass := {r};")),
        ("opts = { :client_secret => \"abc123\" }", format!("opts = {{ :client_secret => \"{r}\" }}")),
        ("x  PGPASSWORD=hunter2", format!("x  PGPASSWORD={r}")),
    ] {
        let kinds: Vec<&str> = want.matches(r).map(|_| ASSIGN).collect();
        check(text, &want, &kinds);
    }
}

#[test]
fn a_generic_value_in_quotes_with_escapes_is_redacted_whole() {
    let r = "[ERK:secret-assignment]";
    check(r#"x.password = "hun\"ter\\2";"#, &format!(r#"x.password = "{r}";"#), &[ASSIGN]);
    check(r"x.password = 'hun\'ter';", &format!("x.password = '{r}';"), &[ASSIGN]);
    check("x.token = `abc123`;", &format!("x.token = `{r}`;"), &[ASSIGN]);
    // A JS template literal may span lines.
    check("x.token = `abc\ndef`;", &format!("x.token = `{r}`;"), &[ASSIGN]);
    // A string with `\n` escapes is one value.
    check(r#"x.secret = "line1\nline2";"#, &format!(r#"x.secret = "{r}";"#), &[ASSIGN]);
}

#[test]
fn a_generic_quoted_value_does_not_span_lines_and_a_cut_off_one_is_redacted_to_its_line_end() {
    let r = "[ERK:secret-assignment]";
    check("x password=\"hunter2\nnext line", &format!("x password=\"{r}\nnext line"), &[ASSIGN]);
}

#[test]
fn code_that_reads_a_secret_from_elsewhere_is_no_hit() {
    for text in [
        "password = getpass()",
        "x token = os.environ[\"TOKEN\"]",
        "self.password = password",
        "x password = args.password",
        "if password == \"x\": pass",
        "x password = ${DB_PASSWORD}",
        "x password=%(password)s",
        "x token = {{ vault_token }}",
    ] {
        clean(text);
    }
}

#[test]
fn keys_that_are_not_secret_are_no_hit() {
    for text in [
        "x password_hint=dog",
        "x passwordless: true",
        "x token_count: 3",
        "x max_tokens=4096",
        "x next_page_token=abc123",
        "x secret_name=db-creds",
        "x tokenizer=bpe",
        "x key=value",
        "x primary_key=id",
        "x PWD=/home/me",
    ] {
        clean(text);
    }
}

#[test]
fn empty_and_placeholder_values_are_no_hit() {
    for text in [
        "x password=",
        "x password= ",
        "x password=\"\"",
        "x password=<password>",
        "x password=\"<your password>\"",
        "x password=changeme",
        "x password=CHANGEME",
        "x password=****",
        "x password=xxxxxx",
        "x password=...",
        "x password=null",
        "x api_key=YOUR_API_KEY",
        "x password=[ERK:secret-assignment]",
        "x password=[ERK:secret-assignment:0123abcd]",
        "x password=[ERK:github-pat:0123abcd] [ERK:high-entropy]",
        "{\"token\": \"[ERK:json-secret:0123abcd] \"}",
        "password: [ERK:yaml-secret]\n",
        "DB_PASSWORD=[ERK:env-secret:ffffffff]\n",
        "postgres://u:[ERK:url-password]@h/db",
        "Authorization: Bearer [ERK:authorization-header:0123abcd]",
        "Cookie: sid=[ERK:session-cookie]",
    ] {
        clean(text);
    }
}

/// A value shaped like a placeholder whose kind is none of the scanner's own holds whatever it holds:
/// erk did not write it, so it is a value like any other (#112; the format detectors since #111).
#[test]
fn issue_112_a_placeholder_erk_could_not_have_written_is_a_value() {
    let r = "[ERK:secret-assignment]";
    check("x password=[ERK:hunter2]", &format!("x password={r}"), &[ASSIGN]);
    check("x password=[ERK:hunter2:0123abcd]", &format!("x password={r}"), &[ASSIGN]);
    check("{\"token\": \"[ERK:hunter2]\"}", "{\"token\": \"[ERK:json-secret]\"}", &[JSON]);
    check("password: \"[ERK:hunter2]\"\n", "password: \"[ERK:yaml-secret]\"\n", &[YAML]);
    check("DB_PASSWORD=[ERK:hunter2]\n", "DB_PASSWORD=[ERK:env-secret]\n", &[ENV]);
    check("postgres://u:[ERK:hunter2]@h/db", "postgres://u:[ERK:connection-string-password]@h/db", &[CONN]);
    check("Authorization: Bearer [ERK:hunter2]\n", "Authorization: Bearer [ERK:authorization-header]\n", &[AUTH]);
    check("Cookie: sid=[ERK:hunter2]\n", "Cookie: sid=[ERK:session-cookie]\n", &[COOKIE]);
}

#[test]
fn a_password_written_against_its_colon_alone_on_a_line_is_redacted() {
    let r = "[ERK:secret-assignment]";
    let value = ["hunt", "er2x"].concat();
    for (before, after) in [("token:", "\n"), ("  password:", ""), ("- secret:", "  \r\n")] {
        check(&format!("{before}{value}{after}"), &format!("{before}{r}{after}"), &["secret-assignment"]);
    }
    // Every other byte such a password may hold is part of it, `&` too, which ends a generic value.
    for b in "_-.+=!@#$%^&*~".chars() {
        check(&format!("password:Tr0ub4dor{b}3x\n"), &format!("password:{r}\n"), &["secret-assignment"]);
        check(&format!("password:Tr0ub4dor{b}\n"), &format!("password:{r}\n"), &["secret-assignment"]);
    }
    // A permission, a name, a URN, a type, a short version, and the same text inside a line.
    for text in ["tokens:write\n", "secret:my-secret-name\n", "token:abc123:read\n", "token:u32,\n", "token:v2\n", "  token:/run/s3cret1\n"]
    {
        clean(text);
    }
    clean(&format!("see token:{value}\n"));
    clean(&format!("token:{value} and more\n"));
}

#[test]
fn keys_in_prose_are_no_hit() {
    for text in [
        "Enter your password: it is printed on the card.",
        "The password is stored in the vault.",
        "Pass the token as the first argument.",
        "See the \"password\" field below.",
        "Rotate the api key: see the runbook",
    ] {
        clean(text);
    }
}

// --- .env and shell ----------------------------------------------------------------------------

#[test]
fn an_env_line_keeps_the_name_and_redacts_the_value() {
    let r = "[ERK:env-secret]";
    check("DB_PASSWORD=hunter2\nDB_HOST=db\n", &format!("DB_PASSWORD={r}\nDB_HOST=db\n"), &[ENV]);
    check("export API_TOKEN=abc123\n", &format!("export API_TOKEN={r}\n"), &[ENV]);
    check("  STRIPE_SECRET=abc123\r\n", &format!("  STRIPE_SECRET={r}\r\n"), &[ENV]);
    // As in dotenv, an unquoted value runs to its line end, so a shell command after the
    // assignment is redacted with it: over-redacting a command is the safer error.
    check("PGPASSWORD=hunter2 psql -h db\n", &format!("PGPASSWORD={r}\n"), &[ENV]);
}

#[test]
fn an_env_value_in_quotes_with_escapes_is_redacted_whole() {
    let r = "[ERK:env-secret]";
    check("API_TOKEN=\"ab\\\"c\\\\d\"\n", &format!("API_TOKEN=\"{r}\"\n"), &[ENV]);
    check("SECRET='it is $not expanded'\n", &format!("SECRET='{r}'\n"), &[ENV]);
    check("TOKEN=ab\\ cd\n", &format!("TOKEN={r}\n"), &[ENV]);
}

#[test]
fn an_env_value_spans_a_line_end_inside_quotes_or_after_a_backslash() {
    let r = "[ERK:env-secret]";
    check("PRIVATE_TOKEN=\"line one\nline two\"\nNEXT=1\n", &format!("PRIVATE_TOKEN=\"{r}\"\nNEXT=1\n"), &[ENV]);
    check("SECRET='line one\nline two'\nNEXT=1\n", &format!("SECRET='{r}'\nNEXT=1\n"), &[ENV]);
    check("API_KEY=abc\\\ndef\nNEXT=1\n", &format!("API_KEY={r}\nNEXT=1\n"), &[ENV]);
    check("API_KEY=abc\\\r\ndef\r\nNEXT=1\r\n", &format!("API_KEY={r}\r\nNEXT=1\r\n"), &[ENV]);
}

#[test]
fn env_values_that_are_references_or_empty_are_no_hit() {
    for text in [
        "PASSWORD=$PASSWORD\n",
        "PASSWORD=${DB_PASSWORD:-}\n",
        "PASSWORD=\n",
        "PASSWORD= \n",
        "PASSWORD=",
        "PASSWORD=\"\"\n",
        "PASSWORD_HINT=dog\n",
        "PASSWORDLESS=true\n",
        "TOKEN_COUNT=3\n",
    ] {
        clean(text);
    }
}

// --- JSON -----------------------------------------------------------------------------------------

#[test]
fn a_json_field_keeps_the_key_and_redacts_the_string() {
    let r = "[ERK:json-secret]";
    check(r#"{"user": "bob", "password": "hunter2"}"#, &format!(r#"{{"user": "bob", "password": "{r}"}}"#), &[JSON]);
    check(r#"{"clientSecret":"abc123","n":1}"#, &format!(r#"{{"clientSecret":"{r}","n":1}}"#), &[JSON]);
    check("{'api_key': 'abc123'}", &format!("{{'api_key': '{r}'}}"), &[JSON]);
    // Pretty-printed with the value on the next line.
    check("{\n  \"token\":\n    \"abc123\"\n}", &format!("{{\n  \"token\":\n    \"{r}\"\n}}"), &[JSON]);
}

#[test]
fn a_json_string_with_escapes_and_newline_escapes_is_one_value() {
    let r = "[ERK:json-secret]";
    check(r#"{"token":"ab\"c\\d"}"#, &format!(r#"{{"token":"{r}"}}"#), &[JSON]);
    check(r#"{"client_secret": "line1\nline2\n"}"#, &format!(r#"{{"client_secret": "{r}"}}"#), &[JSON]);
}

#[test]
fn json_inside_a_json_string_is_read_through_its_escapes() {
    let r = "[ERK:json-secret]";
    check(r#"{"body": "{\"password\":\"hunter2\"}"}"#, &format!(r#"{{"body": "{{\"password\":\"{r}\"}}"}}"#), &[JSON]);
    // `\\\"` is an escaped quote of the inner string, part of the value.
    check(r#""{\"token\": \"ab\\\"c\"}""#, &format!(r#""{{\"token\": \"{r}\"}}""#), &[JSON]);
}

#[test]
fn an_assignment_inside_a_string_ends_at_an_escape() {
    let r = "[ERK:secret-assignment]";
    check(r#"log("user=bob\npassword=hunter2\n")"#, &format!(r#"log("user=bob\npassword={r}\n")"#), &[ASSIGN]);
    check("docker run -e \"PASSWORD=hunter2\" img", &format!("docker run -e \"PASSWORD={r}\" img"), &[ASSIGN]);
}

#[test]
fn a_json_string_does_not_span_a_raw_line_end_and_a_cut_off_one_is_redacted_to_its_line_end() {
    let r = "[ERK:json-secret]";
    check("{\"password\": \"hunter2\n\"user\": \"bob\"}", &format!("{{\"password\": \"{r}\n\"user\": \"bob\"}}"), &[JSON]);
}

#[test]
fn json_fields_that_are_not_secret_strings_are_no_hit() {
    for text in [
        r#"{"password": null}"#,
        r#"{"password": ""}"#,
        r#"{"password": true}"#,
        r#"{"password_hint": "dog"}"#,
        r#"{"passwordless": true}"#,
        r#"{"token_count": 3}"#,
        r#"{"eos_token": "[EOS]"}"#,
        r#"{"password": "${DB_PASSWORD}"}"#,
        r#"{"password": "<password>"}"#,
        r#"{"password": process.env.PASSWORD}"#,
    ] {
        clean(text);
    }
}

// --- YAML -----------------------------------------------------------------------------------------

#[test]
fn a_yaml_field_keeps_the_key_and_redacts_the_value() {
    let r = "[ERK:yaml-secret]";
    check("db:\n  password: hunter2\n  host: db\n", &format!("db:\n  password: {r}\n  host: db\n"), &[YAML]);
    check("users:\n  - name: bob\n  - api_key: abc123\n", &format!("users:\n  - name: bob\n  - api_key: {r}\n"), &[YAML]);
    check("password: hunter2 # rotate monthly\n", &format!("password: {r} # rotate monthly\n"), &[YAML]);
    check("password: !!str hunter2\n", &format!("password: !!str {r}\n"), &[YAML]);
}

#[test]
fn issue_110_a_tag_or_anchor_with_no_value_after_it_on_its_line_is_the_value() {
    let r = "[ERK:yaml-secret]";
    check("password: &hunter2xyz\n", &format!("password: {r}\n"), &[YAML]);
    check("password: &hunter2xyz", &format!("password: {r}"), &[YAML]);
    check("password: !hunter2xyz\n", &format!("password: {r}\n"), &[YAML]);
    check("password: !!str &hunter2xyz\n", &format!("password: !!str {r}\n"), &[YAML]);
    check("password: &hunter2xyz \r\nnext: 1\n", &format!("password: {r} \r\nnext: 1\n"), &[YAML]);
    check("password: &hunter2xyz # old\n", &format!("password: {r} # old\n"), &[YAML]);
    // A token over the cap (128 bytes) is redacted whole, not from its 128th byte.
    let long = format!("&{}tail", "Q".repeat(200));
    check(&format!("password: {long}\n"), &format!("password: {r}\n"), &[YAML]);
    check(&format!("password: !!str {long}\n"), &format!("password: !!str {r}\n"), &[YAML]);
}

#[test]
fn issue_110_a_tag_or_anchor_before_a_value_on_its_line_is_still_skipped() {
    let r = "[ERK:yaml-secret]";
    check("password: &pw hunter2\n", &format!("password: &pw {r}\n"), &[YAML]);
    check("password: !!str &pw hunter2\n", &format!("password: !!str &pw {r}\n"), &[YAML]);
    check("password: !vault |\n  abc123\nnext: 1\n", &format!("password: !vault |\n  {r}\nnext: 1\n"), &[YAML]);
    check("token: !!str \"hunter2\"\n", &format!("token: !!str \"{r}\"\n"), &[YAML]);
    clean("password: &pw *other\n");
    clean("password: !!null ~\n");
}

/// A tag or anchor that ends its line names the block node below it when the next line is indented
/// deeper (or starts a `- ` item at the key's column), and a bare `!!tag` or word-only `!Tag` is a
/// tag. Neither is the value (#110's rule reads them as one otherwise).
#[test]
fn issue_110_a_tag_or_anchor_before_a_block_node_is_skipped() {
    clean("password: &pw\n  from: vault\n");
    clean("api_key: &api_key\n  value: abc\n");
    clean("client_secret: &cs # comment\n  from: vault\n");
    clean("password: &pw\n\n  # the vault path\n  from: vault\n");
    clean("password: &pw\n- one\n- two\n");
    clean("password: !!str &pw\n  from: vault\n");
    clean("token: !Ref\n");
    clean("secret: !!binary\n");
    clean("secret: !aws/secret\n");
    check("  password: &hunter2xyz\nnext: 1\n", "  password: [ERK:yaml-secret]\nnext: 1\n", &[YAML]);
    check("  password: &hunter2xyz\n  next: 1\n", "  password: [ERK:yaml-secret]\n  next: 1\n", &[YAML]);
}

/// A parameter of a multi-line Rust signature reads like `key: &anchor`; where the token is the
/// whole value, it is code, not a value.
#[test]
fn issue_110_a_reference_type_in_a_rust_signature_is_no_hit() {
    clean("fn f(\n    password: &str,\n    token: &Secret,\n) {}\n");
    clean("fn f(\n    token: &Secret\n) {}\n");
    clean("fn f(\n    token: &[u8],\n) {}\n");
    clean("fn f(\n    password: &str\n) -> Result<(), E> {\n");
}

/// `&mut`, `&dyn` and `&'x` before text on the same line are skipped like any anchor, and what
/// follows is the value, as on main, whatever it ends in.
#[test]
fn issue_110_reference_looking_token_before_a_value_mut() {
    check("password: &mut hunter2x\n", &format!("password: &mut {r}\n", r = "[ERK:yaml-secret]"), &[YAML]);
}

#[test]
fn issue_110_reference_looking_token_before_a_value_dyn() {
    check("password: &dyn S3cr3t!x\n", &format!("password: &dyn {r}\n", r = "[ERK:yaml-secret]"), &[YAML]);
}

#[test]
fn issue_110_reference_looking_token_before_a_value_lifetime() {
    check("password: &'pw hunter2xyz\n", &format!("password: &'pw {r}\n", r = "[ERK:yaml-secret]"), &[YAML]);
}

#[test]
fn issue_110_reference_looking_token_before_a_value_list_item_mut() {
    check("- password: &mut p@ssw0rd!\n", &format!("- password: &mut {r}\n", r = "[ERK:yaml-secret]"), &[YAML]);
}

#[test]
fn issue_110_reference_looking_token_before_a_value_second_token() {
    check("password: !x &'a hunter2x\n", &format!("password: !x &'a {r}\n", r = "[ERK:yaml-secret]"), &[YAML]);
}

#[test]
fn issue_110_reference_looking_token_before_a_value_ending_in_code_bytes() {
    let r = "[ERK:yaml-secret]";
    for end in [";", ",", ")", ">", "{"] {
        check(&format!("password: &mut hunter2{end}\n"), &format!("password: &mut {r}\n"), &[YAML]);
    }
    check("password: &dyn S3cr3t!x;\n", &format!("password: &dyn {r}\n"), &[YAML]);
    check("password: &'pw hunter2xyz,\n", &format!("password: &'pw {r}\n"), &[YAML]);
    check("password: &mut Xk9#mQ2$vL7!pZ;\n", &format!("password: &mut {r}\n"), &[YAML]);
    check("password: &mut p@ss>w0rd>\n", &format!("password: &mut {r}\n"), &[YAML]);
}

#[test]
fn issue_110_reference_looking_token_before_a_quoted_value() {
    let r = "[ERK:yaml-secret]";
    check("secret: &mut \"hunter2xyz\";\n", &format!("secret: &mut \"{r}\";\n"), &[YAML]);
    check("secret: &mut \"hunter2xyz\",\n", &format!("secret: &mut \"{r}\",\n"), &[YAML]);
}

#[test]
fn issue_110_reference_looking_token_before_a_value_then_a_closing_line() {
    let r = "[ERK:yaml-secret]";
    check("cfg:\n  password: &mut hunter2xyz\n}\n", &format!("cfg:\n  password: &mut {r}\n}}\n"), &[YAML]);
    check("cfg:\n  password: &mut hunter2xyz\n]\n", &format!("cfg:\n  password: &mut {r}\n]\n"), &[YAML]);
    check("cfg:\n  password: &mut hunter2xyz\n\n)\n", &format!("cfg:\n  password: &mut {r}\n\n)\n"), &[YAML]);
}

/// `token: &'a str,` is a false positive on main too (the token is skipped, `str,` is the value);
/// this keeps main's behavior rather than a rule that cannot tell a type from a word.
#[test]
fn issue_110_a_lifetime_reference_with_a_type_after_it_is_as_on_main() {
    check("struct S<'a> {\n    token: &'a str,\n}\n", "struct S<'a> {\n    token: &'a [ERK:yaml-secret]\n}\n", &[YAML]);
}

#[test]
fn a_yaml_value_in_quotes_with_escapes_is_redacted_whole() {
    let r = "[ERK:yaml-secret]";
    check("token: \"ab\\\"c\\\\d\"\n", &format!("token: \"{r}\"\n"), &[YAML]);
    check("token: 'it''s here'\n", &format!("token: '{r}'\n"), &[YAML]);
    // Quoted scalars may span lines.
    check("token: \"line one\n  line two\"\nnext: 1\n", &format!("token: \"{r}\"\nnext: 1\n"), &[YAML]);
}

#[test]
fn a_yaml_block_scalar_is_redacted_through_its_last_indented_line() {
    let r = "[ERK:yaml-secret]";
    let text = "tls:\n  private_key: |\n    line one\n\n    line two\n  other: x\n";
    check(text, &format!("tls:\n  private_key: |\n    {r}\n  other: x\n"), &[YAML]);
    let text = "secret: >-  # folded\n  part one\n  part two\nnext: 1\n";
    check(text, &format!("secret: >-  # folded\n  {r}\nnext: 1\n"), &[YAML]);
    let text = "- token: |+\n    abc\n- token: x2\n";
    check(text, &format!("- token: |+\n    {r}\n- token: {r}\n"), &[YAML, YAML]);
}

#[test]
fn yaml_fields_that_are_not_secret_values_are_no_hit() {
    for text in [
        "passwordless: true\n",
        "token_count: 3\n",
        "password_hint: dog\n",
        "password:\n  file: /run/secret\n",
        "password: \"\"\n",
        "password: ~\n",
        "password: null\n",
        "password: ${PASSWORD}\n",
        "password: <password>\n",
        "password: changeme\n",
        "password: *default_password\n",
        "password: {from: vault}\n",
        "token: |\n\nnext: 1\n",
        "Password: use the one in the vault\n",
        "eos_token: \"[EOS]\"\n",
    ] {
        clean(text);
    }
}

// --- connection strings ----------------------------------------------------------------------------

#[test]
fn a_database_or_broker_url_keeps_the_user_and_host_and_redacts_the_password() {
    let r = "[ERK:connection-string-password]";
    for (scheme, user) in
        [("postgres", "app"), ("postgresql+asyncpg", "app"), ("mysql", "root"), ("mongodb+srv", "app"), ("redis", ""), ("amqp", "guest")]
    {
        let text = format!("DATABASE_URL={scheme}://{user}:hunter2@db.internal:5432/app?sslmode=require\n");
        check(&text, &format!("DATABASE_URL={scheme}://{user}:{r}@db.internal:5432/app?sslmode=require\n"), &[CONN]);
    }
    // An unescaped `@` or `:` in the password is covered: the password runs to the last `@`.
    check("postgres://app:p@ss:w0rd@db/app", &format!("postgres://app:{r}@db/app"), &[CONN]);
    check("jdbc:mysql://app:hunter2@db/app", &format!("jdbc:mysql://app:{r}@db/app"), &[CONN]);
}

#[test]
fn a_key_value_connection_string_redacts_its_password() {
    let r = "[ERK:connection-string-password]";
    check(
        "dsn: host=db port=5432 dbname=app user=app password=hunter2 sslmode=require\n",
        &format!("dsn: host=db port=5432 dbname=app user=app password={r} sslmode=require\n"),
        &[CONN],
    );
    check(
        "Server=db;Database=app;User Id=sa;Password=hunter2;Encrypt=true",
        &format!("Server=db;Database=app;User Id=sa;Password={r};Encrypt=true"),
        &[CONN],
    );
    check("x Uid=sa;Pwd=hunter2;Server=db", &format!("x Uid=sa;Pwd={r};Server=db"), &[CONN]);
    // libpq quoting: a quoted value with escapes.
    check(r"host=db password='hun ter\'2' dbname=app", &format!("host=db password='{r}' dbname=app"), &[CONN]);
    // At the start of a line it is still a connection string, not a shell variable.
    check("password=hunter2 host=db\n", &format!("password={r} host=db\n"), &[CONN]);
    // Inside a JSON string, the value ends at the closing quote.
    check(r#"{"dsn": "host=db password=hunter2"}"#, &format!(r#"{{"dsn": "host=db password={r}"}}"#), &[CONN]);
}

#[test]
fn connection_strings_without_a_password_are_no_hit() {
    for text in [
        "postgres://app@db/app",
        "postgres://app:@db/app",
        "postgres://app:${DB_PASSWORD}@db/app",
        "redis://localhost:6379/0",
        "mongodb://db1:27017,db2:27017/app",
        "x pwd=/home/me",
    ] {
        clean(text);
    }
}

// --- URLs -------------------------------------------------------------------------------------------

#[test]
fn a_url_keeps_the_user_and_host_and_redacts_the_password() {
    let r = "[ERK:url-password]";
    check("see https://bob:hunter2@example.com/a?b=c", &format!("see https://bob:{r}@example.com/a?b=c"), &[URL]);
    check(
        "git clone https://x-access-token:abc123def@example.com/o/r.git",
        &format!("git clone https://x-access-token:{r}@example.com/o/r.git"),
        &[URL],
    );
    check("[repo](ftp://bob:hunter2@files.example.com)", &format!("[repo](ftp://bob:{r}@files.example.com)"), &[URL]);
    check("\"https://bob:hunter2@example.com\"", &format!("\"https://bob:{r}@example.com\""), &[URL]);
}

#[test]
fn urls_without_a_password_are_no_hit() {
    for text in [
        "https://example.com:8443/x",
        "https://bob@example.com/x",
        "ssh://git@example.com/o/r.git",
        "https://bob:<password>@example.com",
        "https://bob:****@example.com",
        "http://a:b",
        "https://example.com/@bob:x",
        "://bob:hunter2@x",
    ] {
        clean(text);
    }
}

// --- headers ---------------------------------------------------------------------------------------

#[test]
fn an_authorization_header_keeps_the_scheme_and_redacts_the_credentials() {
    let r = "[ERK:authorization-header]";
    check("Authorization: Bearer abc.def-123\n", &format!("Authorization: Bearer {r}\n"), &[AUTH]);
    check("proxy-authorization: Basic dXNlcjpwYXNz\r\n", &format!("proxy-authorization: Basic {r}\r\n"), &[AUTH]);
    check("curl -H \"Authorization: token abc123\" https://x", &format!("curl -H \"Authorization: token {r}\" https://x"), &[AUTH]);
    check("curl -H 'authorization: Bearer abc123' x", &format!("curl -H 'authorization: Bearer {r}' x"), &[AUTH]);
    check(r#"{"Authorization": "Bearer abc123"}"#, &format!(r#"{{"Authorization": "Bearer {r}"}}"#), &[AUTH]);
    check("Authorization: abc123token\n", &format!("Authorization: {r}\n"), &[AUTH]);
    // A scheme with parameters: everything after the scheme.
    check(
        "Authorization: AWS4-HMAC-SHA256 Credential=k/20250101/us/s3/aws4_request, Signature=abc\n",
        &format!("Authorization: AWS4-HMAC-SHA256 {r}\n"),
        &[AUTH],
    );
}

#[test]
fn a_header_inside_a_quoted_string_ends_where_an_escape_starts() {
    let r = "[ERK:authorization-header]";
    // Headers do not span lines; inside a JSON string, the `\r\n` escape ends the value.
    check(
        r#"{"raw": "GET / HTTP/1.1\r\nAuthorization: Basic dXNlcjpwYXNz\r\nHost: x"}"#,
        &format!(r#"{{"raw": "GET / HTTP/1.1\r\nAuthorization: Basic {r}\r\nHost: x"}}"#),
        &[AUTH],
    );
    check(r#"x = "Authorization: Bearer abc\"d""#, &format!(r#"x = "Authorization: Bearer {r}\"d""#), &[AUTH]);
}

#[test]
fn authorization_headers_without_credentials_are_no_hit() {
    for text in [
        "Authorization: Bearer ${TOKEN}\n",
        "Authorization: Bearer <token>\n",
        "Authorization: Bearer\n",
        "Authorization:\n",
        "Authorization: see the docs\n",
        "Send the Authorization header with each request.",
    ] {
        clean(text);
    }
}

#[test]
fn an_api_key_header_redacts_its_value() {
    let r = "[ERK:api-key-header]";
    check("X-Api-Key: abc123\n", &format!("X-Api-Key: {r}\n"), &[API]);
    check("x-api-key:abc123\n", &format!("x-api-key:{r}\n"), &[API]);
    check(r#"headers = {"X-Auth-Token": "abc123"}"#, &format!(r#"headers = {{"X-Auth-Token": "{r}"}}"#), &[API]);
    check("curl -H 'PRIVATE-TOKEN: abc123' x", &format!("curl -H 'PRIVATE-TOKEN: {r}' x"), &[API]);
}

#[test]
fn api_key_headers_without_a_key_are_no_hit() {
    for text in ["X-Api-Key: ${API_KEY}\n", "X-Api-Key: set it to your key\n", "X-Api-Key:\n", "X-Api-Key: <key>\n"] {
        clean(text);
    }
}

#[test]
fn a_cookie_header_redacts_session_cookies_only() {
    let r = "[ERK:session-cookie]";
    check("Cookie: theme=dark; sessionid=abc123; lang=en\n", &format!("Cookie: theme=dark; sessionid={r}; lang=en\n"), &[COOKIE]);
    check("Set-Cookie: PHPSESSID=abc123; Path=/; HttpOnly\n", &format!("Set-Cookie: PHPSESSID={r}; Path=/; HttpOnly\n"), &[COOKIE]);
    check("Cookie: _gh_sess=\"abc123\"; connect.sid=s%3Aabc\n", &format!("Cookie: _gh_sess=\"{r}\"; connect.sid={r}\n"), &[COOKIE, COOKIE]);
    check("Cookie: remember_user_token=abc123\n", &format!("Cookie: remember_user_token={r}\n"), &[COOKIE]);
}

#[test]
fn cookies_that_are_not_sessions_or_are_empty_are_no_hit() {
    for text in ["Cookie: theme=dark; lang=en\n", "Cookie: session=\n", "Cookie: sid=; theme=dark\n", "Set-Cookie: session=<value>\n"] {
        clean(text);
    }
}

// --- together ---------------------------------------------------------------------------------------

#[test]
fn a_provider_key_in_a_context_is_named_by_its_format() {
    let key = format!("ghp_{}", "aB3".repeat(12));
    let (redacted, kinds) = scan(&format!("GITHUB_TOKEN={key}\n"));
    assert_eq!(redacted, "GITHUB_TOKEN=[ERK:github-pat]\n");
    assert_eq!(kinds, ["github-pat"]);
}

#[test]
fn ordinary_config_and_prose_are_no_hit() {
    for text in [
        "name: app\nreplicas: 3\nimage: app:1.2\n",
        "{\"name\": \"app\", \"tokens\": [1, 2], \"key\": \"id\"}",
        "HOME=/home/me\nPATH=/usr/bin\n",
        "Forgot your password? Reset it from the login page.",
        "https://example.com/reset-password?step=2",
        "the token: a string the server gives you",
    ] {
        clean(text);
    }
}

// --- regressions: secrets the first review found unredacted (PR #45) ---------------------------------

#[test]
fn a_dollar_value_outside_shell_is_a_secret() {
    check(r#"{"password": "$ecretP4ss"}"#, r#"{"password": "[ERK:json-secret]"}"#, &[JSON]);
    check("password: $Ecret99\n", "password: [ERK:yaml-secret]\n", &[YAML]);
    check("x password=$ecretP4ss", "x password=[ERK:secret-assignment]", &[ASSIGN]);
    check("Authorization: Bearer $TOKEN\n", "Authorization: Bearer [ERK:authorization-header]\n", &[AUTH]);
    // In single quotes a shell does not expand `$`.
    check("PASSWORD='$ecretP4ss'\n", "PASSWORD='[ERK:env-secret]'\n", &[ENV]);
    // A default after `:-` may be the secret itself.
    check("PASSWORD=${DB_PASSWORD:-hunter2x}\n", "PASSWORD=[ERK:env-secret]\n", &[ENV]);
    // erk's placeholder is one only as the whole value.
    check(r#"x password="[ERK:x]realsecret""#, r#"x password="[ERK:secret-assignment]""#, &[ASSIGN]);
    // In shell and `.env` values, and as `${NAME}` anywhere, a reference is still no hit.
    for text in ["PASSWORD=$PASSWORD\n", "PASSWORD=\"$DB_PASSWORD\"\n", r#"{"password": "${DB_PASSWORD}"}"#, "password: ${PASSWORD}\n"] {
        clean(text);
    }
}

#[test]
fn an_unquoted_value_with_brackets_is_redacted_whole() {
    let r = "[ERK:secret-assignment]";
    for value in ["p@ss[w0rd]", "hunter(2)", "abc{def}", "[realsecret]", "abc<def>ghi", "abc)def"] {
        check(&format!("x password={value}"), &format!("x password={r}"), &[ASSIGN]);
    }
    // A closer that no opener in the value matches ends it when the value could end there.
    check("f(password=hunter2x)", &format!("f(password={r})"), &[ASSIGN]);
    check("[password=hunter2x], x", &format!("[password={r}], x"), &[ASSIGN]);
    // A command substitution outside shell is no placeholder; the value still ends at a blank.
    check("x password=$(cat /run/secret)", &format!("x password={r} /run/secret)"), &[ASSIGN]);
}

#[test]
fn a_blank_after_a_bare_equals_does_not_empty_the_value() {
    check("db.password= hunter2x\n", "db.password= [ERK:secret-assignment]\n", &[ASSIGN]);
    check("[db]\npassword= hunter2x\n", "[db]\npassword= [ERK:env-secret]\n", &[ENV]);
    // libpq skips blanks after `=` too.
    check("host=db dbname=app password= user=app", "host=db dbname=app password= [ERK:connection-string-password]", &[CONN]);
}

#[test]
fn a_key_in_mixed_case_is_secret() {
    check("PassWord=hunter2x\n", "PassWord=[ERK:env-secret]\n", &[ENV]);
    check("x userPassWord=hunter2x", "x userPassWord=[ERK:secret-assignment]", &[ASSIGN]);
    check("PassPhrase: hunter2x\n", "PassPhrase: [ERK:yaml-secret]\n", &[YAML]);
    for text in ["x nextPageToken=abc123", "x maxToken=abc123", "PassWordHint: dog\n", "PassWordLess: true\n"] {
        clean(text);
    }
}

#[test]
fn a_quoted_key_with_an_unquoted_value_is_read() {
    check("\"password\": hunter2x\n", "\"password\": [ERK:json-secret]\n", &[JSON]);
    check("'db_password': hunter2x\n", "'db_password': [ERK:json-secret]\n", &[JSON]);
    check("  - \"token\": correct horse battery\n", "  - \"token\": [ERK:json-secret]\n", &[JSON]);
    check("{\n  \"password\": 12345,\n  \"n\": 1\n}", "{\n  \"password\": [ERK:json-secret],\n  \"n\": 1\n}", &[JSON]);
    check(r#"{"password": 12345}"#, r#"{"password": [ERK:json-secret]}"#, &[JSON]);
    check("\"secret\": |\n  line one\n  line two\nnext: 1\n", "\"secret\": |\n  [ERK:json-secret]\nnext: 1\n", &[JSON]);
}

#[test]
fn a_blank_before_a_header_colon_keeps_the_header() {
    check("{\n  \"Authorization\" : \"Bearer abc123def\"\n}", "{\n  \"Authorization\" : \"Bearer [ERK:authorization-header]\"\n}", &[AUTH]);
    check("X-Api-Key : abc123def\n", "X-Api-Key : [ERK:api-key-header]\n", &[API]);
}

#[test]
fn a_url_password_with_a_path_query_or_fragment_byte_is_redacted_whole() {
    let r = "[ERK:connection-string-password]";
    for password in ["p#ss", "p/ss", "p?ss", "p/s@s"] {
        check(&format!("postgres://app:{password}@db/app"), &format!("postgres://app:{r}@db/app"), &[CONN]);
    }
    check("https://bob:p/ss@example.com/x", "https://bob:[ERK:url-password]@example.com/x", &[URL]);
    // An `@` in the path or query after the host is not the user info's.
    check("https://bob:hunter2@example.com/x?email=a@b.com", "https://bob:[ERK:url-password]@example.com/x?email=a@b.com", &[URL]);
    for text in ["https://example.com/x?to=a:b@c", "http://[::1]:8080/x@y"] {
        clean(text);
    }
}

#[test]
fn a_connection_string_value_is_read_through_its_quoting() {
    let r = "[ERK:connection-string-password]";
    check(
        "Driver={ODBC Driver 18};Server=db;Uid=sa;Pwd={p;ss w0rd};",
        &format!("Driver={{ODBC Driver 18}};Server=db;Uid=sa;Pwd={{{r}}};"),
        &[CONN],
    );
    check("Server=db;Uid=sa;Pwd={a}}b;c};x=1", &format!("Server=db;Uid=sa;Pwd={{{r}}};x=1"), &[CONN]);
    check(r#"Server=db;User Id=sa;Password="a""b;c";"#, &format!(r#"Server=db;User Id=sa;Password="{r}";"#), &[CONN]);
    check(r"host=db user=app password=ab\cd dbname=x", &format!("host=db user=app password={r} dbname=x"), &[CONN]);
    // Cut off inside braces: redacted to the line end.
    check("Server=db;Pwd={p;ss w0rd\nnext", &format!("Server=db;Pwd={{{r}\nnext"), &[CONN]);
}

#[test]
fn an_env_value_keeps_hash_semicolon_and_ampersand() {
    let r = "[ERK:env-secret]";
    for value in ["#Hunter2x", "abc;def", "abc&def", "abc|def>x", "correct horse"] {
        check(&format!("DB_PASSWORD={value}\n"), &format!("DB_PASSWORD={r}\n"), &[ENV]);
    }
    // A `#` after a blank starts a comment.
    check("DB_PASSWORD=abc;def # rotate\n", &format!("DB_PASSWORD={r} # rotate\n"), &[ENV]);
    check("PASSWORD=#set me\n", &format!("PASSWORD={r}\n"), &[ENV]);
}

#[test]
fn a_cut_off_value_that_may_span_lines_is_redacted_to_the_end_of_input() {
    check("password: \"line1\n  line2secret", "password: \"[ERK:yaml-secret]", &[YAML]);
    check("API_TOKEN=\"line1\nline2secret\nline3", "API_TOKEN=\"[ERK:env-secret]", &[ENV]);
    check("SECRET='line1\nline2secret", "SECRET='[ERK:env-secret]", &[ENV]);
    // Escaped JSON inside a JSON string, cut off mid-value (a truncated log line).
    check(r#"{\"password\":\"hunter2x"#, r#"{\"password\":\"[ERK:json-secret]"#, &[JSON]);
    check("{\\\"password\\\":\\\"hunter2x\nnext", "{\\\"password\\\":\\\"[ERK:json-secret]\nnext", &[JSON]);
}

#[test]
fn a_value_that_only_resembles_the_key_is_a_secret() {
    let r = "[ERK:secret-assignment]";
    check("x secret=top_secret", &format!("x secret={r}"), &[ASSIGN]);
    check("x password=My.Password", &format!("x password={r}"), &[ASSIGN]);
    check("x password = new_password", &format!("x password = {r}"), &[ASSIGN]);
    // Code that reads a field of the key's own name is still no hit.
    for text in ["x password = args.password", "x token = self.config.TOKEN", r#"{"password": process.env.PASSWORD}"#] {
        clean(text);
    }
}

#[test]
fn overlapping_hits_merge_into_one_finding_named_by_the_first_to_start() {
    let key = format!("ghp_{}", "aB3".repeat(12));
    // The JSON value starts at `Bearer`, before the key: the union is one `json-secret`.
    let (redacted, kinds) = scan(&format!(r#"{{"token": "Bearer {key}"}}"#));
    assert_eq!(redacted, r#"{"token": "[ERK:json-secret]"}"#);
    assert_eq!(kinds, [JSON]);
}

// --- regressions: secrets the second review found unredacted (PR #45) --------------------------------

#[test]
fn a_dollar_value_is_a_reference_only_with_an_env_var_name() {
    // A line-start `name=` may be a `.properties` or INI line, which reads `$` literally.
    check("password=$ecretP4ss", "password=[ERK:env-secret]", &[ENV]);
    check("db_password=$Ecret99", "db_password=[ERK:env-secret]", &[ENV]);
    check("[db]\npassword=$ecretP4ss", "[db]\npassword=[ERK:env-secret]", &[ENV]);
    check("PASSWORD=$hunter\n", "PASSWORD=[ERK:env-secret]\n", &[ENV]);
    check("PASSWORD=\"$Ecret99\"\n", "PASSWORD=\"[ERK:env-secret]\"\n", &[ENV]);
    check("x password=${db.password}", "x password=[ERK:secret-assignment]", &[ASSIGN]);
    check(r#"{"password": "${Hunter2x}"}"#, r#"{"password": "[ERK:json-secret]"}"#, &[JSON]);
    for text in ["PASSWORD=$DB_PASSWORD\n", "PASSWORD=$_X1\n", "PASSWORD=\"${DB_PASSWORD}\"\n", "x password=${DB_PASSWORD-}"] {
        clean(text);
    }
}

#[test]
fn a_blank_and_a_hash_right_after_the_separator_are_part_of_the_value() {
    // python-dotenv and Java `.properties` both read these as `#Hunter2x`.
    check("DB_PASSWORD= #Hunter2x", "DB_PASSWORD= [ERK:env-secret]", &[ENV]);
    check("DB_PASSWORD=\t#Hunter2x", "DB_PASSWORD=\t[ERK:env-secret]", &[ENV]);
    check("password= #Hunter2x", "password= [ERK:env-secret]", &[ENV]);
    check("PASSWORD= # set me\n", "PASSWORD= [ERK:env-secret]\n", &[ENV]);
    check("password: #Hunter2x\n", "password: [ERK:yaml-secret]\n", &[YAML]);
    check("x password= #Hunter2x", "x password= [ERK:secret-assignment]", &[ASSIGN]);
    // After a value, a blank and `#` start a comment.
    check("DB_PASSWORD=abc #c\n", "DB_PASSWORD=[ERK:env-secret] #c\n", &[ENV]);
    check("password: abc #c\n", "password: [ERK:yaml-secret] #c\n", &[YAML]);
}

#[test]
fn a_command_substitution_is_a_secret() {
    check("DB_PASSWORD=$(echo -n 'Hunter2x' | base64)", "DB_PASSWORD=[ERK:env-secret]", &[ENV]);
    check("export DB_PASSWORD=$(echo Hunter2x)", "export DB_PASSWORD=[ERK:env-secret]", &[ENV]);
    check("DB_PASSWORD=`echo Hunter2x`", "DB_PASSWORD=[ERK:env-secret]", &[ENV]);
    check("DB_PASSWORD=\"$(printf %s Hunter2x)\"", "DB_PASSWORD=\"[ERK:env-secret]\"", &[ENV]);
    check("TOKEN=$(vault read -field=token secret/x)\n", "TOKEN=[ERK:env-secret]\n", &[ENV]);
    check("TOKEN=`cat /run/token`\n", "TOKEN=[ERK:env-secret]\n", &[ENV]);
}

#[test]
fn a_template_is_a_placeholder_only_in_its_simplest_form() {
    check("x password={{ lookup('env','X') | default('Hunter2x') }}", "x password=[ERK:secret-assignment]", &[ASSIGN]);
    check(r#"password: "{{ .Values.pw | default \"Hunter2x\" }}""#, r#"password: "[ERK:yaml-secret]""#, &[YAML]);
    check("x password={{ a, api_token=Hunter2x }}", "x password=[ERK:secret-assignment]", &[ASSIGN]);
    // A statement is no value, and may wrap a literal: it runs to the line end.
    check("x password={% if x %}Hunter2x{% endif %}", "x password=[ERK:secret-assignment]", &[ASSIGN]);
    check("x password=<%= ENV.fetch('X', 'Hunter2x') %>", "x password=[ERK:secret-assignment]", &[ASSIGN]);
    check("x password={{x=1}}", "x password=[ERK:secret-assignment]", &[ASSIGN]);
    for text in [
        "x password={{ vault_token }}",
        "x password={{x}}",
        "x password={{ db.password | b64enc | quote }}",
        "password: \"{{ .Values.pw }}\"\n",
        "password: \"{{ .Values.pw | b64enc }}\"\n",
        "x password=<%= db_password %>",
        "x password=#{db.password}",
        "x password=%(password)s",
    ] {
        clean(text);
    }
}

#[test]
fn a_long_or_unclosed_template_is_redacted_whole() {
    let long = "a".repeat(300);
    check(&format!("x password={{{{ {long} }}}}Hunter2x"), "x password=[ERK:secret-assignment]", &[ASSIGN]);
    // Simple but longer than the cap: no placeholder.
    check(&format!("x password={{{{{long}}}}}"), "x password=[ERK:secret-assignment]", &[ASSIGN]);
    check(
        &format!("x password={{{{ {long} }}}} token=Hunter2x"),
        "x password=[ERK:secret-assignment] token=[ERK:secret-assignment]",
        &[ASSIGN, ASSIGN],
    );
    // No closer on the line: redacted to the line end.
    check("x password={{ Hunter2x and more\nnext", "x password=[ERK:secret-assignment]\nnext", &[ASSIGN]);
    for opener in ["{{", "#{", "{%", "<%"] {
        check(&format!("x password={opener}"), "x password=[ERK:secret-assignment]", &[ASSIGN]);
    }
}

#[test]
fn a_url_password_runs_to_the_last_at_of_the_authority_even_after_digits() {
    let r = "[ERK:connection-string-password]";
    for password in ["1234#abcd", "2024/abc", "1234?x"] {
        check(&format!("postgres://app:{password}@db/app"), &format!("postgres://app:{r}@db/app"), &[CONN]);
    }
    // An `@` in the user is part of it: the password starts at the first `:`.
    check("postgres://a@b:Hunter2x@db/app", &format!("postgres://a@b:{r}@db/app"), &[CONN]);
    // An IPv6 host after the user info.
    check("postgres://app:pa[ss@[::1]:5432/db", &format!("postgres://app:{r}@[::1]:5432/db"), &[CONN]);
    check("https://user:pa]ss@[fe80::1%25en0]:8443/x", "https://user:[ERK:url-password]@[fe80::1%25en0]:8443/x", &[URL]);
    // A port with an `@` after it may be a password.
    check("https://example.com:8443/users/@me", "https://example.com:[ERK:url-password]@me", &[URL]);
    for text in ["https://example.com:8443/users/me", "https://[::1]:8443/a?b=u:p@c", "ssh://git@example.com:22/o/r.git"] {
        clean(text);
    }
}

// --- regressions: secrets the third review of #45 found unredacted (#46) -----------------------------

#[test]
fn a_template_after_an_unquoted_yaml_key_or_a_quoted_key_is_read_before_the_object_test() {
    let y = "[ERK:yaml-secret]";
    let j = "[ERK:json-secret]";
    check(r#"password: {{ .Values.pw | default "Hunter2x" | b64enc }}"#, &format!("password: {y}"), &[YAML]);
    check("  password: {{ .Values.pw | default \"Hunter2x\" }}\n", &format!("  password: {y}\n"), &[YAML]);
    check("password: {{ lookup('env','X') | default('Hunter2x') }}", &format!("password: {y}"), &[YAML]);
    check("password: {% if prod %}Hunter2x{% else %}Devpass9{% endif %}", &format!("password: {y}"), &[YAML]);
    // Blanks inside a template are no prose.
    check("password: <%= ENV.fetch('X', 'Hunter2x') %>\n", &format!("password: {y}\n"), &[YAML]);
    // A ` #` inside a template is no comment; one after it is.
    check("password: {{ x | default \"a #Hunter2x\" }} # dev\n", &format!("password: {y} # dev\n"), &[YAML]);
    check(r#""password": {{ x | default("Hunter2x") | to_json }}"#, &format!(r#""password": {j}"#), &[JSON]);
    check(r#"{"password": {{ x | default("Hunter2x") }}}"#, &format!(r#"{{"password": {j}}}"#), &[JSON]);
    check("\"password\": {% if p %}Hunter2x{% endif %},\n", &format!("\"password\": {j},\n"), &[JSON]);
    for text in [
        "password: {{ .Values.pw }}\n",
        "password: {{ .Values.pw | b64enc }} # from values\n",
        "  password: {{- .Values.pw -}}\n",
        "\"password\": {{ x }},\n",
        "{\"password\": {{ x }}}",
        "password: {a: b}\n",
    ] {
        clean(text);
    }
}

#[test]
fn a_template_statement_runs_to_the_line_end() {
    let r = "[ERK:secret-assignment]";
    for text in [
        "x password={% if prod %}Hunter2x{% else %}Devpass9{% endif %}",
        "x password={% if prod %} Hunter2x{% endif %}",
        "x password=<% if a %>Hunter2x<% end %>",
        "x password=<%- if a -%> Hunter2x <% end %>",
        // A statement after a simple start.
        "x password={{ a }}{% if p %} Hunter2x{% endif %}",
        "x password=abc{% if p %} Hunter2x{% endif %}",
    ] {
        check(text, &format!("x password={r}"), &[ASSIGN]);
    }
    // A template after a blank continues a templated value.
    check("x password={{ a }} {% if p %}Hunter2x{% endif %}", &format!("x password={r}"), &[ASSIGN]);
    check("x password={{ a }} {{ b | default(\"Hunter2x\") }}", &format!("x password={r}"), &[ASSIGN]);
    check("x password={{ a }} token={{ b }}", "x password={{ a }} token={{ b }}", &[]);
    check("x password={% if p %} Hunter2x{% endif %}\nnext", &format!("x password={r}\nnext"), &[ASSIGN]);
    check("PASSWORD={% if p %}Hunter2x # x{% endif %}\n", "PASSWORD=[ERK:env-secret]\n", &[ENV]);
}

#[test]
fn templates_back_to_back_are_one_value() {
    let r = "[ERK:secret-assignment]";
    check("x password={{ a }}{{ b }}", &format!("x password={r}"), &[ASSIGN]);
    check("x password={{ x }}{{ Hunter2x }}", &format!("x password={r}"), &[ASSIGN]);
    check("x password={{ a }}Hunter2x{{ b c }} next=1", &format!("x password={r} next=1"), &[ASSIGN]);
    check("x password={{{ x }}}", &format!("x password={r}"), &[ASSIGN]);
    // A ` #` inside a template does not end a dotenv value.
    check("PASSWORD={{ x | default(\"a #Hunter2x\") }}\n", "PASSWORD=[ERK:env-secret]\n", &[ENV]);
}

#[test]
fn a_properties_or_ini_value_runs_to_the_line_end() {
    let r = "[ERK:secret-assignment]";
    // Java's `Properties.load` reads these as `Abc #9xQ!` and `Hunter2x #tail`.
    check("password=Abc #9xQ!", "password=[ERK:env-secret]", &[ENV]);
    check("[db]\npassword = Hunter2x #tail\n", &format!("[db]\npassword = {r}\n"), &[ASSIGN]);
    check("spring.datasource.password=Hunter2x #tail", &format!("spring.datasource.password={r}"), &[ASSIGN]);
    check("db.password = Hunter2x #tail\nnext=1\n", &format!("db.password = {r}\nnext=1\n"), &[ASSIGN]);
    check("api-key=abc;def,ghi&jkl x\n", &format!("api-key={r}\n"), &[ASSIGN]);
    check("db.password=abc\\\n  def #x\nnext=1\n", &format!("db.password={r}\nnext=1\n"), &[ASSIGN]);
    // Quotes are literal there: with more after the closing quote, the value runs to the line end.
    check("password=\"Hunter2x\" #tail\n", "password=[ERK:env-secret]\n", &[ENV]);
    check("db.password = 'Hunter2x' #tail\n", &format!("db.password = {r}\n"), &[ASSIGN]);
    check("db.password = \"Hunter2x\";\n", &format!("db.password = \"{r}\";\n"), &[ASSIGN]);
    // A dotted key before `: ` is a `.properties` line as often as YAML.
    check("spring.datasource.password: Hunter2x #tail\n", "spring.datasource.password: [ERK:yaml-secret]\n", &[YAML]);
    check("spring.datasource.password: correct horse #x\n", "spring.datasource.password: [ERK:yaml-secret]\n", &[YAML]);
    check("a.password: \"Hunter2x\" #tail\n", "a.password: [ERK:yaml-secret]\n", &[YAML]);
    // Only an environment-style key is read as dotenv, with trailing comments.
    check("DB_PASSWORD=abc #c\n", "DB_PASSWORD=[ERK:env-secret] #c\n", &[ENV]);
    check("DB_PASSWORD=\"abc\" #c\n", "DB_PASSWORD=\"[ERK:env-secret]\" #c\n", &[ENV]);
    check("password: abc #c\n", "password: [ERK:yaml-secret] #c\n", &[YAML]);
    // A comment in code at the start of a line is redacted with the value: the safer error.
    check("token = None  # set later\n", &format!("token = {r}\n"), &[ASSIGN]);
    // A flag is no `.properties` line.
    check("--password=Hunter2x --verbose", &format!("--password={r} --verbose"), &[ASSIGN]);
    // Code at the start of a line is still code, if nothing follows it.
    check("password = os.environ[\"X\"] + \"Hunter2x\"\n", &format!("password = {r}\n"), &[ASSIGN]);
    check("password=args.password #Hunter2x\n", "password=[ERK:env-secret]\n", &[ENV]);
    check("password = os.environ[\"Hunter2x\n", &format!("password = {r}\n"), &[ASSIGN]);
    for text in [
        "password = os.environ[\"DB_PASSWORD\"]\n",
        "password = os.getenv('DB_PASSWORD');\n",
        "password = getpass();\n",
        "password = args.password\n",
        "token = request.form['token']\n",
    ] {
        clean(text);
    }
}

#[test]
fn a_backslash_continues_every_properties_value() {
    let r = "[ERK:secret-assignment]";
    // Java's `Properties.load` reads each as one value that holds `Hunter2x`.
    // A quoted value with more after its closing quote.
    check("password=\"abc\" \\\n    Hunter2x\nnext=1\n", "password=[ERK:env-secret]\nnext=1\n", &[ENV]);
    check("password=\"abc\"\\\n  Hunter2x\nnext=1\n", "password=[ERK:env-secret]\nnext=1\n", &[ENV]);
    check("password='abc' \\\n  Hunter2x\nnext=1\n", "password=[ERK:env-secret]\nnext=1\n", &[ENV]);
    check("db.password = \"abc\" \\\n  Hunter2x\nnext=1\n", &format!("db.password = {r}\nnext=1\n"), &[ASSIGN]);
    check("db.password = \"abc\" \\\r\n  Hunter2x\r\nnext=1\r\n", &format!("db.password = {r}\r\nnext=1\r\n"), &[ASSIGN]);
    // A dotted key before `: `, its value plain or quoted.
    let y = "[ERK:yaml-secret]";
    check("spring.datasource.password: abc \\\n  Hunter2x\nnext: 1\n", &format!("spring.datasource.password: {y}\nnext: 1\n"), &[YAML]);
    check("spring.datasource.password: \"abc\" \\\n  Hunter2x\nnext: 1\n", &format!("spring.datasource.password: {y}\nnext: 1\n"), &[YAML]);
    // An unclosed template or a statement, the value continued on the next line.
    check("password=abc {{ \\\n  Hunter2x }}\nnext=1\n", "password=[ERK:env-secret]\nnext=1\n", &[ENV]);
    check("db.password=abc {{ \\\n  Hunter2x }}\nnext=1\n", &format!("db.password={r}\nnext=1\n"), &[ASSIGN]);
    check("db.password=abc {% if x \\\n  Hunter2x %}\nnext=1\n", &format!("db.password={r}\nnext=1\n"), &[ASSIGN]);
    check("db.password=abc {{ a }} {{ \\\n  b }} Hunter2x\nnext=1\n", &format!("db.password={r}\nnext=1\n"), &[ASSIGN]);
    // An escaped backslash (an even run) continues nothing.
    check("db.password=abc {{ x\\\\\nnext=Hunter2x\n", &format!("db.password={r}\nnext=Hunter2x\n"), &[ASSIGN]);
    check("db.password = \"abc\" x\\\\\nnext=1\n", &format!("db.password = {r}\nnext=1\n"), &[ASSIGN]);
}

#[test]
fn a_statement_ending_in_a_semicolon_keeps_a_placeholder_or_code() {
    for text in [
        "    this.token = null;\n",
        "        flipped.statement.pass = false;\n",
        "        st.pass = false;\n",
        "    this.password = password;\n",
        "    token = None;\n",
        "  password = undefined;\n",
        "password = true;\n",
        "password = nil;\n",
        "password = null ;\n",
        "password = null;;\n",
        "password = getpass();\n",
    ] {
        clean(text);
    }
    // Anything else before the `;` is a hit, as it is without one, and so is a quoted string.
    let r = "[ERK:secret-assignment]";
    check("password = Hunter2x;\n", &format!("password = {r}\n"), &[ASSIGN]);
    check("    this.token = accessToken;\n", &format!("    this.token = {r}\n"), &[ASSIGN]);
    check("password = 1234;\n", &format!("password = {r}\n"), &[ASSIGN]);
    check("password = \"Hunter2x\";\n", &format!("password = \"{r}\";\n"), &[ASSIGN]);
    check("password = 'Hunter2x' ;\n", &format!("password = '{r}' ;\n"), &[ASSIGN]);
    // Only at the line end: more after the `;` is part of a `.properties` value.
    check("password = null; Hunter2x\n", &format!("password = {r}\n"), &[ASSIGN]);
    check("password = null;\\\n  Hunter2x\n", &format!("password = {r}\n"), &[ASSIGN]);
}

#[test]
fn a_dollar_name_is_a_reference_only_after_an_environment_style_key() {
    check("password=$HUNTER2X", "password=[ERK:env-secret]", &[ENV]);
    check("[db]\npassword=$HUNTER2X", "[db]\npassword=[ERK:env-secret]", &[ENV]);
    check("password=\"$HUNTER2X\"\n", "password=\"[ERK:env-secret]\"\n", &[ENV]);
    check("db.password = $HUNTER2X\n", "db.password = [ERK:secret-assignment]\n", &[ASSIGN]);
    check("export password=$HUNTER2X\n", "export password=[ERK:env-secret]\n", &[ENV]);
    for text in ["PASSWORD=$PROD_DB\n", "export PASSWORD=$HUNTER2X\n", "PASSWORD=\"$HUNTER2X\"\n", "password=${DB_PASSWORD}\n"] {
        clean(text);
    }
}

#[test]
fn a_hash_brace_value_is_literal_in_shell_and_env() {
    check("PASSWORD=#{Hunter2x}\n", "PASSWORD=[ERK:env-secret]\n", &[ENV]);
    check("PASSWORD=\"#{Hunter2x}\"\n", "PASSWORD=\"[ERK:env-secret]\"\n", &[ENV]);
    check("PASSWORD='#{Hunter2x}'\n", "PASSWORD='[ERK:env-secret]'\n", &[ENV]);
    check("password=#{Hunter2x}\n", "password=[ERK:env-secret]\n", &[ENV]);
    // Elsewhere it is Ruby's interpolation.
    clean("x password=#{db.password}");
}

#[test]
fn trim_and_raw_markers_keep_a_simple_template_a_placeholder() {
    for text in [
        "x password={{- x -}}",
        "x password={{- .Values.pw | b64enc }}",
        "x password=<%= x -%>",
        "x password=<%== x %>",
        "x password=<%== x -%>",
        "PASSWORD={{- x -}}\n",
    ] {
        clean(text);
    }
    let r = "[ERK:secret-assignment]";
    check("x password={{- x | default(\"Hunter2x\") -}}", &format!("x password={r}"), &[ASSIGN]);
    check("x password=<%== 'Hunter2x' %>", &format!("x password={r}"), &[ASSIGN]);
}

#[test]
fn a_number_after_a_secret_key_keeps_it_secret() {
    check("password2=Hunter2x", "password2=[ERK:env-secret]", &[ENV]);
    check("x password2=Hunter2x", "x password2=[ERK:secret-assignment]", &[ASSIGN]);
    check("DB_PASSWORD_2=Hunter2x\n", "DB_PASSWORD_2=[ERK:env-secret]\n", &[ENV]);
    check(r#"{"token1": "Hunter2x"}"#, r#"{"token1": "[ERK:json-secret]"}"#, &[JSON]);
    for text in ["x password_hint2=dog", "x max_tokens2=5", "x api_key_v2=abc", "x sha256=abc"] {
        clean(text);
    }
}

#[test]
fn the_new_value_rules_fail_closed_at_the_hit_limit() {
    let text =
        "spring.datasource.password=a #b\npassword: {{ x | default(\"y\") }}\nx password={% if p %}z{% endif %}\npassword2=$HUNTER2X\n";
    let at = |max_hits| Scanner::default().with_limits(Limits { max_hits, ..Limits::default() }).scan(text.as_bytes());
    assert_eq!(at(3), Err(ScanError::TooManyHits { limit: 3 }));
    assert_eq!(at(4).map(|s| s.report.findings().len()), Ok(4));
}

// --- regressions: secrets found only on a second pass (#53) -------------------------------------------
// Each input redacted to text that a second scan redacted further. `check` scans twice.

#[test]
fn a_value_after_a_redacted_key_is_found_in_the_same_scan() {
    // `password=…` read as a value only once the key before it was a placeholder.
    let key = format!("ghp_{}", "aB3".repeat(12));
    check(
        &format!("token: {key} password=hunter2x\n"),
        "token: [ERK:github-pat] password=[ERK:secret-assignment]\n",
        &["github-pat", ASSIGN],
    );
}

#[test]
fn a_value_that_reads_longer_once_redacted_is_redacted_whole() {
    // The connection string password `host=` ran to the quote only once it was a placeholder.
    check("password=host=\"", "password=[ERK:env-secret]", &[ENV]);
}

#[test]
fn a_header_value_that_becomes_an_assignment_once_redacted_is_redacted_whole() {
    // The header's value `;` became a placeholder, and `X-Api-Key: [ERK:…]\password` an assignment.
    check("\"X-Api-Key: ;\\password", "\"X-Api-Key: [ERK:secret-assignment]", &[ASSIGN]);
}

// --- limits -------------------------------------------------------------------------------------------

/// Two secrets of each kind, with the detector that finds them.
fn two_of_each() -> Vec<(Box<dyn Detector>, &'static str)> {
    vec![
        (Box::new(Header(HeaderKind::Authorization)), "Authorization: Bearer abc123\nAuthorization: Bearer def456\n"),
        (Box::new(Header(HeaderKind::ApiKey)), "X-Api-Key: abc123\nX-Api-Key: def456\n"),
        (Box::new(Header(HeaderKind::Cookie)), "Cookie: sid=abc123; session=def456\n"),
        (Box::new(Url), "https://a:abc123@x https://b:def456@y"),
        (Box::new(ConnectionString), "postgres://a:abc123@db host=db password=def456"),
        (Box::new(Assignment(Syntax::Json)), r#"{"password": "abc123", "token": "def456"}"#),
        (Box::new(Assignment(Syntax::Yaml)), "password: abc123\ntoken: def456\n"),
        (Box::new(Assignment(Syntax::Env)), "PASSWORD=abc123\nTOKEN=def456\n"),
        (Box::new(Assignment(Syntax::Generic)), "x password=abc123 token=def456"),
    ]
}

#[test]
fn each_detector_stops_only_after_the_hit_limit_is_exceeded() {
    for (detector, text) in two_of_each() {
        let mut hits = Hits::new(1);
        detector.detect(text.as_bytes(), &mut hits);
        assert!(hits.overflowed(), "{}: a second hit was not pushed", detector.kind());
        let mut hits = Hits::new(2);
        detector.detect(text.as_bytes(), &mut hits);
        assert!(!hits.overflowed(), "{}", detector.kind());
        assert_eq!(hits.into_ranges().len(), 2, "{}", detector.kind());
    }
}

#[test]
fn a_scan_past_the_hit_limit_fails_closed() {
    for (detector, text) in two_of_each() {
        let kind = detector.kind();
        let at = |max_hits| {
            Scanner::new(two_of_each().into_iter().filter(|(d, _)| d.kind() == kind).map(|(d, _)| d).collect())
                .with_limits(Limits { max_hits, ..Limits::default() })
                .scan(text.as_bytes())
        };
        assert_eq!(at(1), Err(ScanError::TooManyHits { limit: 1 }), "{kind}");
        assert!(at(2).is_ok(), "{kind}");
    }
}

/// Scans each unit repeated to 1 MiB. A quadratic scan of any of them takes minutes; a linear one
/// well under a second (unoptimized).
#[expect(clippy::disallowed_methods, reason = "timing is the feature: a quadratic scan takes minutes here, a linear one milliseconds")]
fn scans_in_linear_time(units: &[&str]) {
    let size: usize = 1 << 20;
    for unit in units {
        let text = unit.repeat(size.checked_div(unit.len()).unwrap_or(0));
        // Each on its own, or a list that grows runs out of time on a slow machine.
        let started = std::time::Instant::now();
        let scan = Scanner::default().scan(text.as_bytes());
        assert!(scan.is_ok() || scan == Err(ScanError::TooManyHits { limit: Limits::DEFAULT_MAX_HITS }), "{unit:?}");
        assert!(started.elapsed() < crate::test_time::cap(60), "{unit:?}: {:?}", started.elapsed());
    }
}

#[test]
fn adversarial_assignments_scan_in_linear_time() {
    scans_in_linear_time(&[
        "password= ",
        "password=",
        "\"password=\" ",
        "password: ",
        "password:",
        "a=",
        "PasswordPasswordPassword",
        "PASSWORD=\\\n",
    ]);
}

#[test]
fn adversarial_quotes_and_blocks_scan_in_linear_time() {
    scans_in_linear_time(&[
        "password: \"\n",
        "password: '\n",
        "password: |\n",
        "  - token: >\n",
        "\"password\": \"",
        "\"password\":",
        "{\"token\":\"\\",
        "export TOKEN=\"",
        "x token='",
        "host=db password='",
    ]);
}

#[test]
fn adversarial_connection_string_braces_and_quote_escapes_scan_in_linear_time() {
    scans_in_linear_time(&["Server=db;Pwd={", "Server=db;Pwd={a}}", "}}", "Server=db;Password=\"a\"\"", "\"\"", "host=db password=ab\\"]);
}

// The adversarial inputs are split over several tests, each scanning a few units to 1 MiB: this
// keeps every test comfortably inside the 60 s linear-time cap on a slow CI runner while still
// catching quadratic behavior in every unit.

#[test]
fn adversarial_generic_brackets_scan_in_linear_time() {
    scans_in_linear_time(&["x password=(", "x password=)a", "x password=["]);
}

#[test]
fn adversarial_generic_templates_scan_in_linear_time() {
    scans_in_linear_time(&["x password={{", "x password={{,"]);
}

// The template inputs are their own tests, so each stays inside the per-test time limit in an
// unoptimized build: a scan with hits reads its output again (#53).

#[test]
fn adversarial_unclosed_templates_scan_in_linear_time() {
    // Templates read through a closer far away, or never closed on a 1 MiB line.
    let long = format!("x password={{{{ {} }}}}a ", "a".repeat(4096));
    scans_in_linear_time(&[&long, "x password={{ ", "x password={{ }}", "x password=#{", "x password={%%}", "{{ a.b | c }}"]);
}

#[test]
fn adversarial_back_to_back_templates_scan_in_linear_time() {
    // Templates back to back and statements.
    scans_in_linear_time(&["x password={{ a }}{{ ", "x password={{a}}", "{{a}}", "x password={% "]);
}

#[test]
fn adversarial_yaml_and_env_templates_scan_in_linear_time() {
    scans_in_linear_time(&["password: {{ ", "password: {{ a }} ", "\"password\": {{ ", "PASSWORD={{ "]);
}

#[test]
fn adversarial_properties_templates_scan_in_linear_time() {
    scans_in_linear_time(&["PASSWORD={{ a }} ", "a.password=a #", "password=\"a\" ", "a.password: \"a\" ", "x password=<%- "]);
}

#[test]
fn adversarial_continued_properties_values_scan_in_linear_time() {
    // Each a 1 MiB chain of `\` continuations: one value, or one per line.
    scans_in_linear_time(&[
        "password=\"a\" \\\n",
        "db.password = \"a\" \\\n",
        "a.password: a \\\n",
        "a.password: \"a\" \\\n",
        "password=a {{ \\\n",
        "db.password=a {% \\\n",
        "password=a {{ \\\\\\\n",
        "password=a {{ \\\\\n",
        "x.token = null;\n",
        "password = null; \\\n",
    ]);
    // One value continued over 1 MiB, with an unclosed template on every line.
    scans_chain_in_linear_time(&["password=\"a\" ", "a.password: a ", "db.password=a {{ ", "db.password=a "], "{{ \\\n");
}

/// Scans each head followed by `unit` repeated to 1 MiB, as [`scans_in_linear_time`] does.
#[expect(clippy::disallowed_methods, reason = "timing is the feature: a quadratic scan takes minutes here, a linear one milliseconds")]
fn scans_chain_in_linear_time(heads: &[&str], unit: &str) {
    let started = std::time::Instant::now();
    for head in heads {
        let text = format!("{head}{}", unit.repeat((1_usize << 20).checked_div(unit.len()).unwrap_or(0)));
        assert!(Scanner::default().scan(text.as_bytes()).is_ok(), "{head:?}");
    }
    assert!(started.elapsed() < crate::test_time::cap(60), "{:?}", started.elapsed());
}

#[test]
fn adversarial_quoted_keys_and_env_values_scan_in_linear_time() {
    scans_in_linear_time(&["\"password\": ", "\"password\": |\n", "DB_PASSWORD=a ", "DB_PASSWORD=\""]);
}

#[test]
fn adversarial_quoted_keys_and_database_urls_scan_in_linear_time() {
    scans_in_linear_time(&["{\\\"password\\\":\\\"", "postgres://a:p/s@", "postgres://a:1/@", "://a@://a:"]);
}

#[test]
fn adversarial_url_paths_and_mixed_case_keys_scan_in_linear_time() {
    scans_in_linear_time(&["https://a@b:1/", "https://a:1/", "https://a:b/", "PassWordPassWord"]);
}

// --- the table ----------------------------------------------------------------------------------------

#[test]
fn the_readme_lists_every_context_kind() {
    let readme = include_str!("../../README.md");
    let section = readme.split("## Context detectors").nth(1).expect("a Context detectors section");
    let rows: Vec<&str> =
        section.lines().take_while(|l| !l.starts_with("## ")).filter(|l| l.starts_with("| ") && !l.starts_with("| ---")).skip(1).collect();
    let kinds: Vec<&str> = detectors().iter().map(|d| d.kind().name()).collect();
    for kind in &kinds {
        assert!(rows.iter().any(|r| r.contains(&format!("| `{kind}` |"))), "README has no row for {kind}");
    }
    // Rows of this table must not start with a backtick: the format table's test counts those.
    assert!(rows.iter().all(|r| !r.starts_with("| `")), "a context row starts with a backtick");
    let mut unique = kinds.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(rows.len(), unique.len(), "README rows and context kinds differ");
}

#[test]
fn every_context_kind_has_its_own_name() {
    let mut names: Vec<&str> = detectors().iter().map(|d| d.kind().name()).collect();
    let count = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), count);
    let formats: Vec<&str> = crate::formats::detectors().iter().map(|d| d.kind().name()).collect();
    assert!(names.iter().all(|n| !formats.contains(n)), "a context kind reuses a format's name");
}

// --- names and values apart: lists, name and value members, fields -------------------------------

#[test]
fn each_secret_string_of_a_list_under_a_secret_name_is_redacted() {
    let r = "[ERK:json-secret]";
    check(r#"{"tokens": ["hunter2x", "Zq9x7Lm"], "n": 1}"#, &format!(r#"{{"tokens": ["{r}", "{r}"], "n": 1}}"#), &[JSON, JSON]);
    check(r#"{"password":["hunter2x"]}"#, &format!(r#"{{"password":["{r}"]}}"#), &[JSON]);
    check("{'api_keys': ['hunter2x', \"it's 1\"]}", &format!("{{'api_keys': ['{r}', \"it's 1\"]}}"), &[JSON]);
    check(
        "{\n  \"API_KEYS\": [\n    1,\n    \"hunter2x\"\n  ]\n}",
        &format!("{{\n  \"API_KEYS\": [\n    1,\n    \"{r}\"\n  ]\n}}"),
        &[JSON],
    );
    check(r#"{"secrets": [["hunter2x"], ["hunter3x"]]}"#, &format!(r#"{{"secrets": [["{r}"], ["{r}"]]}}"#), &[JSON, JSON]);
    check(r#""{\"tokens\":[\n\"hunter2x\"]}""#, &format!(r#""{{\"tokens\":[\n\"{r}\"]}}""#), &[JSON]);
    check(r#"{"tokens": ["hunter2x"#, &format!(r#"{{"tokens": ["{r}"#), &[JSON]);
    // The strings of a list are read for what is inside them as before.
    check(r#"{"password": ["x token=abc"]}"#, r#"{"password": ["x token=[ERK:secret-assignment]"]}"#, &[ASSIGN]);
}

/// Under a secret name a list holds messages, names and words as often as secrets.
#[test]
fn words_in_a_list_under_a_secret_name_are_no_hit() {
    for text in [
        r#"{"password": ["is too short (8 at least)", "can't be blank"]}"#,
        r#"{"secrets": ["DB_PASSWORD", "NPM_TOKEN", "db-password"]}"#,
        r###"{"tokens": ["the", "quick", "##ation", "\u00e9t\u00e9s"]}"###,
        r#"{"tokens": ["line1\nline2", "a1", "[ERK:json-secret:0123abcd]", "<token-1>"]}"#,
        r#"{"tokens": [101, 7592, 1234567, 102]}"#,
        r#"{"max_tokens": ["hunter2x"], "special_tokens": ["hunter2x"], "stop_tokens": ["hunter2x"]}"#,
        r#"{"tokens": [{"text": "hunter2x"}], "keys": ["hunter2x"]}"#,
        r#"{"tokens": "hunter2x"}"#,
    ] {
        clean(text);
    }
}

#[test]
fn a_value_member_beside_a_secret_name_is_redacted() {
    let r = "[ERK:json-secret]";
    for (before, after) in [
        (r#"{"name":"DB_PASSWORD","value":""#, r#""}"#),
        (r#"{"Key": "api_key", "Value": ""#, r#""}"#),
        (r#"{"key":"token","type":"text","n":1,"on":true,"value":""#, r#""}"#),
        (r#"{"value": ""#, r#"", "name": "DB_PASSWORD"}"#),
        ("{\n  \"name\": \"DB_PASSWORD\",\n  \"value\": \"", "\"\n}"),
        ("{'name': 'DB_PASSWORD', 'value': '", "'}"),
        (r#""{\"name\":\"DB_PASSWORD\",\"value\":\""#, r#"\"}""#),
        (r#""{\n  \"value\": \""#, r#"\",\n  \"name\": \"DB_PASSWORD\"\n}""#),
        (r#"{"name":"DB_PASSWORD","value":""#, ""),
    ] {
        check(&format!("{before}hunter2{after}"), &format!("{before}{r}{after}"), &[JSON]);
    }
    // An escaped quote in the value does not end it, whichever side the name is on.
    check(r#"{"name":"token","value":"ab\"c"}"#, &format!(r#"{{"name":"token","value":"{r}"}}"#), &[JSON]);
    check(r#"{"value":"ab\"c\\","name":"token"}"#, &format!(r#"{{"value":"{r}","name":"token"}}"#), &[JSON]);
}

#[test]
fn members_that_name_no_secret_value_are_no_hit() {
    for text in [
        r#"{"name":"DB_HOST","value":"hunter2"}"#,
        r#"{"name":"max_tokens","value":"hunter2"}"#,
        r#"{"name":"DB_PASSWORD","value":""}"#,
        r#"{"name":"DB_PASSWORD","value":"${DB_PASSWORD}"}"#,
        r#"{"name":"tokens","value":12345678}"#,
        r#"{"name":"DB_PASSWORD","value":["hunter2"]}"#,
        r#"{"name":"token","in":"query","description":"hunter2"}"#,
        r#"{"title":"DB_PASSWORD","value":"hunter2"}"#,
        r#"{"name":"DB_PASSWORD"},{"value":"hunter2"}"#,
        r#"{"name":"DB_PASSWORD","from":{"value":"hunter2"}}"#,
    ] {
        clean(text);
    }
}

#[test]
fn a_header_with_a_list_or_a_value_member_is_read() {
    check(
        r#"{"Authorization": ["Bearer abc123def"], "a": 1}"#,
        r#"{"Authorization": ["Bearer [ERK:authorization-header]"], "a": 1}"#,
        &[AUTH],
    );
    check(
        r#"{"Set-Cookie":["theme=dark","sid=abc123; Path=/"]}"#,
        r#"{"Set-Cookie":["theme=dark","sid=[ERK:session-cookie]; Path=/"]}"#,
        &[COOKIE],
    );
    check(
        r#"{"name":"authorization","value":"Bearer abc123def"}"#,
        r#"{"name":"authorization","value":"Bearer [ERK:authorization-header]"}"#,
        &[AUTH],
    );
    check(r#"{"name":"X-Goog-Api-Key","value":"abc123def"}"#, r#"{"name":"X-Goog-Api-Key","value":"[ERK:api-key-header]"}"#, &[API]);
    clean(r#"{"name":"authorization","value":"the user logs in"}"#);
    check(
        r#""{\"Authorization\": \"Bearer abc123def\",\"a\":1}""#,
        r#""{\"Authorization\": \"Bearer [ERK:authorization-header]\",\"a\":1}""#,
        &[AUTH],
    );
    // A schema or an empty value of a header is no secret, and a hit on its bracket broke the JSON.
    clean(r#"{"Authorization": {"type": "string"}, "X-Api-Key": {"in": "header"}, "Cookie": []}"#);
    clean(r#"{"Authorization": null, "X-Api-Key": null,"a":{"X-Vault-Token":null}}"#);
    check("\"Authorization\": Bearer abc123def\n", "\"Authorization\": Bearer [ERK:authorization-header]\n", &[AUTH]);
    check(r#"{"X-Api-Key": 1234, "n": 1}"#, r#"{"X-Api-Key": [ERK:api-key-header], "n": 1}"#, &[API]);
}

/// Headers as `CloudFront` writes them: an object, or a list of objects, that holds the value.
#[test]
fn a_header_with_an_object_that_holds_its_value_is_read() {
    let cookie = r#"{"value":"a=1; sid=abc123","n":1}"#;
    let redacted = r#"{"value":"a=1; sid=[ERK:session-cookie]","n":1}"#;
    check(&format!(r#"{{"cookie":{cookie},"x":1}}"#), &format!(r#"{{"cookie":{redacted},"x":1}}"#), &[COOKIE]);
    check(
        &format!(r#"{{"set-cookie": [{cookie}, {cookie}]}}"#),
        &format!(r#"{{"set-cookie": [{redacted}, {redacted}]}}"#),
        &[COOKIE, COOKIE],
    );
    check(
        r#""{\"authorization\":{\"value\":\"Bearer abc123def\"}}""#,
        r#""{\"authorization\":{\"value\":\"Bearer [ERK:authorization-header]\"}}""#,
        &[AUTH],
    );
    // Members that are no string in front of the value, and two members that hold one.
    for first in [r#""a":{"b":["/",{}]}"#, r#""a":[]"#, r#""a":-1.5e+3"#, r#""Value":"b=2""#] {
        let object = |value: &str| format!(r#"{{"cookie":{{{first},"value":"sid={value}"}}}}"#);
        check(&object("abc123"), &object("[ERK:session-cookie]"), &[COOKIE]);
    }
    let two = |value: &str| format!(r#"{{"cookie":{{"value":"sid={value}","value":"x"}}}}"#);
    check(&two("abc123"), &two("[ERK:session-cookie]"), &[COOKIE]);
    let field = Field::named("cookie").member("value", |_| None);
    check_field(field, "sid=abc123", "sid=[ERK:session-cookie]", &[COOKIE]);
    assert_eq!(Field::named("authorization").member("note", |_| None), Field::NONE);
    assert_eq!(Field::named("password").member("value", |_| None), Field::NONE);
}

/// A cookie is found in any string under its header, as stores with typed values write it.
#[test]
fn a_cookie_anywhere_under_its_header_is_read() {
    for (before, after) in [
        (r#"{"cookie":{"raw":"a=1; "#, r#"","n":1}}"#),
        (r#"{"cookie":{"S":""#, r#""}}"#),
        (r#"{"set-cookie":{"L":[{"S":"a=1"},{"S":""#, r#"; Path=/"}]}}"#),
        (r#"{"cookie":{"value":[1,null,""#, r#""]}}"#),
        (r#""{\"cookie\":{\"string\":\""#, r#"\"}}""#),
    ] {
        check(&format!("{before}sid=abc123{after}"), &format!("{before}sid=[ERK:session-cookie]{after}"), &[COOKIE]);
    }
    clean(r#"{"cookie":{"originalMaxAge":null,"httpOnly":true,"path":"/"}}"#);
    let raw = Field::named("cookie").member("raw", |_| None);
    check_field(raw, "sid=abc123", "sid=[ERK:session-cookie]", &[COOKIE]);
    let nested = raw.element().member("tokens", |_| None).element().member("S", |_| None);
    check_field(nested, "sid=abc123", "sid=[ERK:session-cookie]", &[COOKIE]);
    let named = Field::named("cookie").member("value", |member| (member == "name").then_some("password"));
    check_field(named.element(), "sid=abc123", "sid=[ERK:session-cookie]", &[COOKIE]);
    assert!(!raw.reads_number("123456"));
}

/// A string under a cookie header may hold headers itself: a dump, a command, JSON.
#[test]
fn a_header_in_a_string_under_a_cookie_header_is_read() {
    for (before, after) in [
        (r#"{"cookie":{"raw":"HTTP/1.1 200 OK\r\nSet-Cookie: theme=1\r\nSet-Cookie: "#, r#"\r\n"}}"#),
        (r#"{"set-cookie":["theme=1; Path=/\r\nSet-Cookie: "#, r#""]}"#),
        (r#"{"cookie":{"cmd":"curl 'https://h/?a=1' -H 'Cookie: "#, r#"'"}}"#),
        (r#"{"cookie":{"raw":"{\"set-cookie\":[\"theme=1\",\""#, r#"\"]}"}}"#),
        (r#"{"cookie":{"raw":"{'set-cookie': ['theme=1', '"#, r#"']}"}}"#),
    ] {
        check(&format!("{before}sid=abc123{after}"), &format!("{before}sid=[ERK:session-cookie]{after}"), &[COOKIE]);
    }
}

/// JavaScript names its members without quotes and has comments.
#[test]
fn a_cookie_in_a_javascript_object_under_its_header_is_read() {
    for (before, after) in [
        (r#"{"cookie":{raw:""#, r#"",n:1}}"#),
        ("{'cookie': {/* a jar */ list: ['a=1', '", "']}}"),
        ("{\"cookie\":[ // of the user\n \"", "\"]}"),
    ] {
        check(&format!("{before}sid=abc123{after}"), &format!("{before}sid=[ERK:session-cookie]{after}"), &[COOKIE]);
    }
}

/// Go writes a header map with the type of each list, and code may hold more than JSON.
#[test]
fn a_cookie_in_code_under_its_header_is_read() {
    for (before, after) in [
        (r#"http.Header{"Cookie":[]string{""#, r#""}, "Host":[]string{"h"}}"#),
        (r#"http.Header{"Set-Cookie":[]string{"a=1; Path=/", ""#, r#"; Path=/"}}"#),
        (r#"{"cookie": {expires: new Date(0), raw: ""#, r#""}}"#),
        (r#"{"cookie": [String(""#, r#"")]}"#),
    ] {
        check(&format!("{before}sid=abc123{after}"), &format!("{before}sid=[ERK:session-cookie]{after}"), &[COOKIE]);
    }
}

/// A cookie header in the list or object of another one has its own 64 KiB, as when a scan starts
/// between the two; a stream finds the same.
#[test]
fn a_cookie_header_far_into_another_one_streams_like_a_whole_scan() {
    let scanner = Scanner::default();
    let far = "\"a\",".repeat(14_000);
    let long = "a=1; ".repeat(9_000);
    for (text, hits) in [
        (format!("\"cookie\":[{far}{{\"set-cookie\":[\"b=1\",\"{long}sid=abc123\"]}}]\n"), 1),
        // The inner list ends before the cookie, which is then too far from the outer one.
        (format!("\"cookie\":[{far}{{\"set-cookie\":[\"b=1\"]}},\"{long}sid=abc123\"]\n"), 0),
    ] {
        assert_eq!(scanner.scan(text.as_bytes()).expect("scans").report.findings().len(), hits);
        for shift in [0, 131_072, 147_456] {
            let text = format!("{}{text}{}", "x\n".repeat(shift / 2), "y\n".repeat(200_000));
            let whole = scanner.scan(text.as_bytes()).expect("scans").redacted;
            let mut stream = scanner.stream();
            let mut out = Vec::new();
            for piece in text.as_bytes().chunks(65_536) {
                out.extend(stream.feed(piece).expect("feeds"));
            }
            out.extend(stream.finish().expect("finishes"));
            assert!(out == whole, "{hits} hits, shift {shift}");
        }
    }
}

/// Which strings in a header's list or object are its values, and which nested ones are passed over.
#[test]
fn the_values_of_a_header_are_those_no_name_beside_them_claims() {
    let long = format!(r#"{{"a":["{}"],"value":"x"}}"#, "a".repeat(1024));
    for (text, want) in [
        (r#"{"name":"password","value":"x"}"#, &[] as &[&str]),
        (r#"[{"value":"x","name":"password"},{"name":"b","value":"y"},"z"]"#, &["y", "z"]),
        (r#"{"value":"x","name":"password""#, &[]),
        (r#"{"a":[[[[1]]]],"value":"x"}"#, &["x"]),
        (r#"{"a":[[[[[1]]]]],"value":"x"}"#, &[]),
        (&long, &[]),
    ] {
        let values = header_values(text.as_bytes(), 0, Quote::Plain);
        assert_eq!(values.into_iter().map(|value| &text[value]).collect::<Vec<_>>(), want, "{text}");
    }
}

/// A cookie at the end of a long string, far into a header's list or object, is read by a stream as by a
/// whole scan wherever its window is cut: only when it is near enough to the name to be in one window.
#[test]
fn a_cookie_far_from_its_header_streams_like_a_whole_scan() {
    let scanner = Scanner::default();
    let cookie = |len: usize| format!("{}sid=abc123", "a=1; ".repeat(len / 5));
    for (items, len, hits) in [(2_500, 40_000, 1), (12_000, 60_000, 0)] {
        for text in [
            format!("\"cookie\":[{}\"{}\"]\n", "\"a\",".repeat(items), cookie(len)),
            format!("\"cookie\":[{}{{\"value\":\"{}\"}}]\n", "null,".repeat(items), cookie(len)),
        ] {
            assert_eq!(scanner.scan(text.as_bytes()).expect("scans").report.findings().len(), hits);
            for shift in [0, 131_072, 147_456] {
                let text = format!("{}{text}{}", "x\n".repeat(shift / 2), "y\n".repeat(200_000));
                let whole = scanner.scan(text.as_bytes()).expect("scans").redacted;
                let mut stream = scanner.stream();
                let mut out = Vec::new();
                for piece in text.as_bytes().chunks(65_536) {
                    out.extend(stream.feed(piece).expect("feeds"));
                }
                out.extend(stream.finish().expect("finishes"));
                assert!(out == whole, "{items} items, shift {shift}");
            }
        }
    }
}

/// The escaped quotes around a cookie stay, so the text is still JSON and no part of the cookie is left.
#[test]
fn a_quoted_cookie_in_json_text_is_redacted_whole() {
    let r = "[ERK:session-cookie]";
    check(r#"{"Cookie":"sid=\"abc123\"; a=b"}"#, &format!(r#"{{"Cookie":"sid=\"{r}\"; a=b"}}"#), &[COOKIE]);
    check(r#"{"Set-Cookie":["sid=\"abc123\""]}"#, &format!(r#"{{"Set-Cookie":["sid=\"{r}\""]}}"#), &[COOKIE]);
    check(r#""{\"Cookie\":\"sid=\\\"abc123\\\"\"}""#, &format!(r#""{{\"Cookie\":\"sid=\\\"{r}\\\"\"}}""#), &[COOKIE]);
}

/// A count or a position is no token; a one-time code of six digits is, and any number is a password.
#[test]
fn a_short_number_under_a_token_name_is_a_count() {
    for text in [r#"{"token": 1234}"#, "{\n  \"progressToken\": 3,\n}", r#"{"token":0.0000025}"#, r#"{"token": -100000}"#] {
        clean(text);
    }
    check(r#"{"token": 123456}"#, r#"{"token": [ERK:json-secret]}"#, &[JSON]);
    check(r#"{"password": 1234}"#, r#"{"password": [ERK:json-secret]}"#, &[JSON]);
    check(r#""{\"password\":1234}""#, r#""{\"password\":[ERK:json-secret]}""#, &[JSON]);
    for after in [";", "&x", "'", "`"] {
        check(&format!(r#"\"password\":1234{after}"#), &format!(r#"\"password\":[ERK:json-secret]{after}"#), &[JSON]);
    }
    clean(r#""{\"token\":1234,\"password\":null,\"secret\":{}}""#);
}

#[test]
fn the_type_string_is_a_placeholder() {
    clean(r#"{"username": "string", "password": "string"}"#);
    check(r#"{"password": "string1"}"#, r#"{"password": "[ERK:json-secret]"}"#, &[JSON]);
}

/// What `field` makes of `value`: the output without digests, and redacting it again changes nothing.
#[track_caller]
fn check_field(field: Field, value: &str, want: &str, kinds: &[&str]) {
    let scanner = Scanner::default();
    let scan = scanner.scan_field(field, value.as_bytes()).expect("scans");
    assert_eq!(crate::report::without_digests(&scan.redacted), want, "{value:?}");
    assert_eq!(scan.report.findings().iter().map(|f| f.kind().name()).collect::<Vec<_>>(), kinds, "{value:?}");
    let again = scanner.scan_field(field, &scan.redacted).expect("scans");
    assert!(again.report.is_empty() && again.redacted == scan.redacted, "redacting {value:?} twice changed it");
}

#[test]
fn a_field_is_scanned_with_what_its_name_says() {
    let json = "[ERK:json-secret]";
    for name in ["password", "api_key", "DB_PASSWORD", "userPassWord", "x.client-secret", "password2"] {
        for value in ["7", "hunter2", "correct horse", "a \"b\"\nc", "é"] {
            check_field(Field::named(name), value, json, &[JSON]);
        }
        for value in ["", "string", "changeme", "<password>", "${DB_PASSWORD}", "****"] {
            check_field(Field::named(name), value, value, &[]);
        }
    }
    let pat = format!("ghp_{}", "aB3".repeat(12));
    check_field(Field::named("token"), &pat, "[ERK:github-pat]", &["github-pat"]);
    check_field(Field::named("token"), &format!("Bearer {pat}"), json, &[JSON]);
    check_field(Field::named("Authorization"), "Bearer abc123", "Bearer [ERK:authorization-header]", &[AUTH]);
    check_field(Field::named("Authorization"), "the user logs in", "the user logs in", &[]);
    check_field(Field::named("cookie"), "a=1; sid=abc", "a=1; sid=[ERK:session-cookie]", &[COOKIE]);
    check_field(Field::named("X-Api-Key"), "k", "[ERK:api-key-header]", &[API]);
    check_field(Field::named("tokens").element(), "hunter2", json, &[JSON]);
    // No secret by its name until the key in it is redacted; then it is, so it is replaced whole at once.
    let letters = format!("ghp_{}", "abC".repeat(12));
    check_field(Field::named("tokens").element(), &format!("my,{letters}"), json, &[JSON]);
    for (field, value) in [
        (Field::named("tokens"), "hunter2"),
        (Field::named("tokens").element(), "the"),
        (Field::named("password").element(), "8 characters or more"),
    ] {
        check_field(field, value, value, &[]);
    }
    for name in ["max_tokens", "password_hint", "pass word", "", "user", "pwd"] {
        assert_eq!(Field::named(name), Field::NONE, "{name}");
        assert_eq!(Field::named(name).element(), Field::NONE, "{name}");
    }
}

#[test]
fn a_value_field_takes_the_name_beside_it() {
    let beside = |member: &'static str, name: &'static str| Field::of("value", move |asked| (asked == member).then_some(name));
    check_field(beside("name", "DB_PASSWORD"), "hunter2", "[ERK:json-secret]", &[JSON]);
    check_field(beside("Key", "authorization"), "Bearer abc123", "Bearer [ERK:authorization-header]", &[AUTH]);
    assert_eq!(beside("name", "DB_PASSWORD").element(), Field::NONE);
    assert!(Field::named("DB_PASSWORD").reads_number("1") && !beside("name", "DB_PASSWORD").reads_number("1234567"));
    assert!(Field::named("token").reads_number("123456") && !Field::named("token").reads_number("12345"));
    assert!(!Field::named("password").element().reads_number("1234567") && !Field::NONE.reads_number("1234567"));
    assert_eq!(beside("title", "DB_PASSWORD"), Field::NONE);
    assert_eq!(beside("name", "DB_HOST"), Field::NONE);
    assert_eq!(Field::of("note", |_| Some("DB_PASSWORD")), Field::NONE);
    assert_eq!(Field::of("password", |_| None), Field::named("password"));
}

#[test]
fn a_value_over_the_cap_is_no_field_hit() {
    let fits = "a".repeat(MAX_QUOTED - 1);
    check_field(Field::named("password"), &fits, "[ERK:json-secret]", &[JSON]);
    check_field(Field::named("X-Api-Key"), &fits, "[ERK:api-key-header]", &[API]);
    let over = "a".repeat(MAX_QUOTED);
    check_field(Field::named("password"), &over, &over, &[]);
    check_field(Field::named("X-Api-Key"), &over, &over, &[]);
}

/// A list longer than the cap, and names whose value is far away, read the same in a stream, wherever its
/// window is cut.
#[test]
fn lists_and_members_stream_like_a_whole_scan() {
    let scanner = Scanner::default();
    let item = "\"hunter2\",";
    let list = format!("{{\"tokens\":[{}\"end\"]}}\n", item.repeat(12_000));
    let found = scanner.scan(list.as_bytes()).expect("scans").report.findings().len();
    assert_eq!(found, MAX_QUOTED.div_ceil(item.len()), "the strings that start within the cap");
    let long = "a".repeat(MAX_QUOTED - 1);
    let pair = format!("{{\"value\":\"{long}\",\"name\":\"token\"}} {{\"name\":\"token\",\"value\":\"{long}\"}}\n");
    assert_eq!(scanner.scan(pair.as_bytes()).expect("scans").report.findings().len(), 2);
    for shift in [0, 40_000] {
        let text = format!("{}{}", " ".repeat(shift), format!("{list}{pair}").repeat(3));
        let whole = scanner.scan(text.as_bytes()).expect("scans").redacted;
        for chunk in [4_097, 700_000] {
            let mut stream = scanner.stream();
            let mut out = Vec::new();
            for piece in text.as_bytes().chunks(chunk) {
                out.extend(stream.feed(piece).expect("feeds"));
            }
            out.extend(stream.finish().expect("finishes"));
            assert!(out == whole, "shift {shift}, chunk {chunk}");
        }
    }
}

#[test]
fn adversarial_lists_and_members_scan_in_linear_time() {
    scans_in_linear_time(&[
        r#""token":["#,
        r#""token":["token","#,
        r#""tokens":[[["#,
        r#""cookie":["cookie","#,
        r#""cookie":{{'"#,
        r#"\"cookie\":{{'"#,
        r#"\"password\":{{'"#,
        r#"\"password\":1{{'"#,
        r#""cookie":{"value":"sid=\\"#,
        r#""name":"token","#,
        r#"'x\',"name":"token","#,
        r#""value":"","name":"token","#,
        r#"\"value\":\"\\\",\"name\":\"token\","#,
        r#""name":"token","value":"\"#,
        r#""name":"cookie","a":1,"#,
    ]);
    scans_chain_in_linear_time(&[r#""tokens":["#], r#""a","#);
    scans_chain_in_linear_time(&[r#""tokens":["#], "[");
}

/// Many quoted header names in one line: what one of them reads is not read again for each of the next.
/// Counted in bytes, not seconds, within the 64 KiB one look may read.
#[test]
fn repeated_header_members_read_each_byte_a_few_times() {
    let scanner = Scanner::default();
    for unit in [
        r#""cookie":1,"#,
        r#"{"cookie":null},"#,
        r#""cookie":x,"#,
        r#"\"cookie\":1,"#,
        r#""cookie":{"a":{"#,
        r#""cookie":{"a":{},"#,
        r#""cookie":{"a":[[[["#,
        r#""cookie":{"#,
        r#""cookie":["#,
        r#""cookie":{"a":"b","#,
        r#""Authorization":{"cookie":{"a":[],"#,
        r#""cookie":[{"value":"","#,
    ] {
        let work = |size: usize| {
            let text = unit.repeat(size.div_ceil(unit.len()));
            crate::work::of(|| drop(scanner.scan(text.as_bytes()).expect("scans")))
        };
        let (few, many) = (work(8 * 1024), work(64 * 1024));
        assert!(few > 0 && many <= few.saturating_mul(10), "{unit}: {few} bytes read of 8 KiB, {many} of 64 KiB");
    }
}

// --- the reading of the line stays ------------------------------------------------------------------
// The reading of lists and objects under a header's name adds hits to the reading of the rest of the line
// and takes none away. These tests hold the scan to the line's reading as it was before there was another.

/// [`headers`] as it was before lists and objects were read.
fn reference_headers(input: &[u8], which: HeaderKind, hits: &mut Hits) {
    let mut at = 0;
    while at < input.len() && !hits.overflowed() {
        let Some(token) = next_token(input, at) else { return };
        let end = skip(input, token, is_key_byte);
        at = end;
        let start = after_escape(input, token, end);
        let name = input.get(start..end).unwrap_or_default();
        let Some(kind) = header_kind(name) else { continue };
        let mut p = end;
        let mut lead = before(input, start);
        if lead.is_some_and(|q| QUOTES.contains(&q) && get(input, end) == Some(q)) {
            p = p.saturating_add(1);
            lead = before(input, start.saturating_sub(1));
        }
        // Not part of a URL (`https://x-access-token:…@`) or of a longer name. Blanks may come before
        // the colon: Jackson pretty-prints `"Authorization" : "…"`.
        p = skip_blank(input, p);
        if lead.is_some_and(|b| b"/:@=?&%".contains(&b)) || get(input, p) != Some(b':') {
            continue;
        }
        let v = skip_blank(input, p.saturating_add(1));
        // A cookie value may be quoted, so a cookie header runs on past a `"`.
        let stops: &[u8] = if kind == HeaderKind::Cookie { b"'`\\" } else { b"\"'`\\" };
        let (region, resume, capped) = match get(input, v) {
            Some(q) if QUOTES.contains(&q) => {
                let quoted = quoted(input, v, Escape::Backslash, false);
                let capped = !quoted.closed && quoted.inner.len() >= MAX_QUOTED;
                (trim_end(input, quoted.inner), quoted.end, capped)
            }
            _ => {
                let end = skip_bounded(input, v, MAX_QUOTED, |b| !is_line_end(b) && !stops.contains(&b));
                let capped = end.saturating_sub(v) >= MAX_QUOTED;
                (trim_end(input, v..end), end, capped)
            }
        };
        at = at.max(resume);
        if capped || kind != which {
            continue;
        }
        match kind {
            HeaderKind::Authorization => {
                if let Some(range) = credentials(input, region) {
                    push_value(input, range, hits);
                }
            }
            HeaderKind::ApiKey => {
                let blank = input.get(region.clone()).is_some_and(|r| r.iter().any(|&b| is_blank(b)));
                if !blank && let Some(range) = accept(input, region, Interp::Literal) {
                    push_value(input, range, hits);
                }
            }
            HeaderKind::Cookie => reference_cookies(input, region, hits),
        }
    }
}

/// [`cookies`] as it was before lists and objects were read.
fn reference_cookies(input: &[u8], region: Range<usize>, hits: &mut Hits) {
    let mut at = region.start;
    while at < region.end && !hits.overflowed() {
        let part_end =
            input.get(at..region.end).and_then(|p| p.iter().position(|&b| b == b';')).map_or(region.end, |p| at.saturating_add(p));
        let part = skip_blank(input, at)..part_end;
        at = part_end.saturating_add(1);
        let Some(eq) = input.get(part.clone()).and_then(|p| p.iter().position(|&b| b == b'=')) else { continue };
        let name = trim_end(input, part.start..part.start.saturating_add(eq));
        if !input.get(name).is_some_and(is_session_cookie) {
            continue;
        }
        let v = skip_blank(input, part.start.saturating_add(eq).saturating_add(1));
        // Read no further than the cookie, or each of many would read those after it too (#117).
        let cookie = input.get(..part.end).unwrap_or_default();
        let value = if get(input, v) == Some(b'"') {
            let inner = v.saturating_add(1);
            inner..skip(cookie, inner, |b| b != b'"').min(part.end)
        } else {
            v..skip(cookie, v, |b| !b.is_ascii_whitespace() && b != b'"').min(part.end)
        };
        if let Some(range) = accept(input, value, Interp::Literal) {
            push_value(input, range, hits);
        }
    }
}

/// The secret of every text in [`HEADER_TEXTS`].
const SEC: &str = "abcd1234";

/// Texts with a secret in or near a header in quotes, and whether it must be found. Many were missed at some
/// time by a reading of lists and objects that took the place of the reading of the line.
const HEADER_TEXTS: &[(bool, &str)] = &[
    (true, r#"{"cookie":{"path":"/","opts":{"a":1},"value":"sid=abcd1234"}}"#),
    (true, r#"{"cookie":{"flags":[],"value":"sid=abcd1234"}}"#),
    (true, r#"{"cookie":{"expires":-1.5e+3,"value":"sid=abcd1234"}}"#),
    (true, r#"{"cookie":{"value":"sid=abcd1234","value":"x"}}"#),
    (true, r#"{"cookie":{"Value":"sid=abcd1234","value":"theme=dark"}}"#),
    (true, r#"{"cookie":{"value":["sid=abcd1234"]}}"#),
    (true, r#"{"cookie":{"raw":"sid=abcd1234"}}"#),
    (false, r#"{"cookie":{"sid":"abcd1234"}}"#),
    (true, r#"{"headers":{"cookie":[{"opts":{"a":1},"value":"sid=abcd1234"}]}}"#),
    (true, r#"{"authorization":{"meta":{"a":1},"value":"Bearer abcd1234efgh"}}"#),
    (true, r#"{"cookie":1,"a":"sid=abcd1234"}"#),
    (true, r#""Cookie": sid=abcd1234, theme=dark"#),
    (true, r#""Cookie": sid=abcd1234; b=x"#),
    (true, r#""Cookie": sid="abcd1234"; a=b"#),
    (false, r#""Cookie": a=1, sid="abcd1234""#),
    (true, r#""Authorization": Bearer abcd1234efgh, x"#),
    (false, r#""Cookie": {{sid=abcd1234 'x'}}; sid=abcd1234"#),
    (true, r#""X-Api-Key": abcd1234,efgh5678"#),
    (true, r#"{"cookie":{"name":"password","value":"sid=abcd1234"}}"#),
    (false, r#"{"cookie":{"name":"sid","value":"abcd1234"}}"#),
    (true, r#"{"cookie":{"name":"theme","value":"sid=abcd1234"}}"#),
    (true, r#"{"cookie":{"S":"theme=x; sid=abcd1234"}}"#),
    (true, r#"{"cookie":{"string":"sid=abcd1234"}}"#),
    (true, r#"{"cookie":{"stringValue":"sid=abcd1234"}}"#),
    (true, r#"{"set-cookie":{"L":[{"S":"sid=abcd1234; Path=/"}]}}"#),
    (true, r#"{"headers":{"cookie":{"raw":"sid=abcd1234","parsed":{"a":"b"}}}}"#),
    (true, r#"{"cookie":{"0":"sid=abcd1234","1":"b=c"}}"#),
    (false, r#"{"authorization":{"S":"Bearer abcd1234efgh"}}"#),
    (false, r#"{"authorization":{"string":"Bearer abcd1234efgh"}}"#),
    (false, r#"{"x-api-key":{"S":"abcd1234efgh"}}"#),
    (true, r#"{"cookie":{"cookie":{"a":"sid=abcd1234"}}}"#),
    (true, r#"{"cookie":{"a":"{\"cookie\":\"sid=abcd1234\"}"}}"#),
    (true, r#"{"cookie":{"dump":"HTTP/1.1 200 OK\r\nSet-Cookie: theme=1\r\nSet-Cookie: sid=abcd1234\r\n"}}"#),
    (true, r#"{"set-cookie":["theme=1; Path=/\r\nSet-Cookie: sid=abcd1234"]}"#),
    (false, r#"{"set-cookie":["theme=1\nsid=abcd1234; Path=/"]}"#),
    (true, r#"{"set-cookie":["theme=1\nSet-Cookie: sid=abcd1234; Path=/"]}"#),
    (false, r#"{"set-cookie":"theme=1\nSet-Cookie: sid=abcd1234; Path=/"}"#),
    (true, r#"{"cookie":{"raw":"theme=1\r\nCookie: sid=abcd1234"}}"#),
    (true, r#"{"cookie":{"raw":"GET /?a=1 HTTP/1.1\r\nHost: h\r\nCookie: theme=x; sid=abcd1234\r\n"}}"#),
    (true, r#"{"cookie":{"raw":"GET /?a=1 HTTP/1.1\r\nHost: h\r\nCookie: sid=abcd1234\r\n"}}"#),
    (true, r#"{"cookie":{"raw":"{\"set-cookie\":[\"theme=1\",\"sid=abcd1234\"]}"}}"#),
    (true, r#"{"cookie":{"raw":"{\"set-cookie\":[\"theme=1; Path=/\",\"sid=abcd1234; Path=/\"]}"}}"#),
    (true, r#"{"cookie":{"raw":"{\"theme\":\"a=1\",\"cookie\":\"sid=abcd1234\"}"}}"#),
    (true, r#"{"cookie":{"cmd":"curl 'https://h/?a=1' -H 'Cookie: sid=abcd1234'"}}"#),
    (true, r#"{"cookie":{"cmd":"curl -H \"Cookie: sid=abcd1234\" https://h/?a=1"}}"#),
    (true, r#"{"cookie":{"cmd":"curl https://h/?a=1 -H \"Cookie: sid=abcd1234\""}}"#),
    (true, r#""cookie": {"Set-Cookie": sid=abcd1234; Path=/}"#),
    (true, r#"{"cookie":{"cookie": sid=abcd1234}}"#),
    (true, r#"{"cookie":{"a":"b"},"set-cookie":"sid=abcd1234"}"#),
    (true, r#"{"cookie":["a=1","sid=abcd1234","x=\"sid=efgh5678\""]}"#),
    (true, "{'cookie': {'raw': 'sid=abcd1234'}}"),
    (true, r#"{'cookie': {'raw': "sid=abcd1234"}, 'x': "it's"}"#),
    (true, r#"{"cookie":{"note":"it's","raw":"sid=abcd1234"}}"#),
    (true, r#"{"cookie":{"a":1.5e3,"b":-2,"c":true,"raw":"sid=abcd1234"}}"#),
    (true, r#"{"cookie":{/* c */"raw":"sid=abcd1234"}}"#),
    (true, r#"{cookie: {raw: "sid=abcd1234"}}"#),
    (true, r#"{"cookie":{raw:"sid=abcd1234"}}"#),
    (true, r#"{"cookie":{a:1,raw:"sid=abcd1234"}}"#),
    (true, r#"{"cookie":["sid=abcd1234",{"name":"password","value":"hunter2xyz"}]}"#),
    (true, r#"{"cookie":{"raw":"sid=abcd1234"}} {"cookie":{"raw":"sid=efgh5678"}}"#),
    (true, r#"{"cookie":{"raw":"sid=\"abcd1234\"; a=2"}}"#),
    (true, r#"{"cookie":{"repr":"{'set-cookie': ['a=1','sid=abcd1234']}"}}"#),
    (true, r#"http.Header{"Cookie":[]string{"sid=abcd1234"}, "Host":[]string{"h"}}"#),
    (true, r#"http.Header{"Set-Cookie":[]string{"a=1; Path=/", "sid=abcd1234; Path=/"}}"#),
    (true, r#"map[string]interface {}{"cookie":map[string]string{"raw":"sid=abcd1234"}}"#),
    (true, r#"{"cookie":[]string{"theme=x; sid=abcd1234"}}"#),
    (true, r#"{"cookie": { expires: new Date(0), raw: "sid=abcd1234" }}"#),
    (true, r#"{"cookie": [String("sid=abcd1234")]}"#),
    (true, r#"{"cookie": [("Set-Cookie", "sid=abcd1234")]}"#),
    (false, r#"{"cookie": {raw: `sid=abcd1234`}}"#),
    (false, r#"{"cookie": {"raw": "sid=" + "abcd1234"}}"#),
    (true, r#"{"cookie": {"max": x > 1, "raw": "sid=abcd1234"}}"#),
    (true, r#"{"cookie": {"x": <omitted>, "raw": "sid=abcd1234"}}"#),
    (true, r#"{"cookie": {"x": undefined, $raw: "sid=abcd1234"}}"#),
    (true, r#"{"cookie": {/* user's jar */ raw: "sid=abcd1234"}}"#),
    (true, r#"{"cookie": {/* the "best" jar */ raw: "sid=abcd1234"}}"#),
    (true, r#"{"cookie": {/* see (1) */ raw: "sid=abcd1234"}}"#),
    (true, r#"{"cookie": {raw: sid=abcd1234; Path=/}}"#),
    (true, r#"{"cookie": {raw: sid=abcd1234}}"#),
    (true, r#"{"cookie": [sid=abcd1234]}"#),
    (true, r#"{"cookie": [theme=x; sid=abcd1234; Path=/]}"#),
    (true, r#"{"Set-Cookie": [sid=abcd1234; Path=/, theme=x]}"#),
    (true, r#""cookie": {sid=abcd1234}"#),
    (false, r#"{"cookie":{"cookies":[{"name":"sid","value":"abcd1234"}]}}"#),
    (true, r#"{"cookie":[["sid=abcd1234"]]}"#),
    (true, r#"{"cookie":[],"note":"sid=abcd1234"}"#),
    (true, r#"{"cookie":{"a":[]},"x":"Cookie: sid=abcd1234"}"#),
    (true, r#"{"cookie": [theme=x; sid=abcd1234]}"#),
    (true, r#""X-Api-Key": [abcd1234]"#),
    (true, r#"{"X-Api-Key": abcd1234}"#),
    (false, r#""Authorization": [Bearer abcd1234]"#),
    (true, r#"{"Authorization": "Bearer abcd1234"}"#),
    (true, r#"{"cookie":{"sid=abcd1234":1}}"#),
    (true, r#"{"cookie":null,"note":"a=b","set-cookie":"sid=abcd1234"}"#),
    (true, r#"{"cookie":{"a":"b=c"},"set-cookie":"sid=abcd1234"}"#),
    (true, r#"{"cookie":null,"note":"a=b","set-cookie": sid=abcd1234}"#),
    (true, r#"{"cookie": [String("a=1"), String("sid=abcd1234")]}"#),
];

/// Every byte of a hit of the reading of the line before lists and objects were read is in a hit now, but
/// for JSON's brackets and commas, blanks, and the backslashes of escaped quotes at its ends.
#[track_caller]
fn check_line_reading(text: &str) {
    let input = text.as_bytes();
    for kind in [HeaderKind::ApiKey, HeaderKind::Authorization, HeaderKind::Cookie] {
        let (mut old, mut new) = (Hits::new(10_000), Hits::new(10_000));
        reference_headers(input, kind, &mut old);
        headers(input, kind, &mut new);
        let new = new.into_ranges();
        for hit in old.into_ranges() {
            let around = |at: &usize| input.get(*at).is_none_or(|b| b"{}[],\\ \t".contains(b));
            let start = hit.clone().find(|at| !around(at)).unwrap_or(hit.end);
            let end = hit.clone().rfind(|at| !around(at)).map_or(start, |at| at.saturating_add(1));
            // Only brackets, or `null,`.
            if accept(input, start..end, Interp::Literal).is_none() {
                continue;
            }
            let left = (start..end).find(|at| !new.iter().any(|range| range.contains(at)));
            assert_eq!(left, None, "{kind:?}: a byte of {hit:?} is left in {text:?}");
        }
    }
}

/// A secret that both readings of a header find takes one slot of the scan's limit.
#[test]
fn a_header_read_twice_counts_once() {
    let text = r#"{"cookie":"sid=abcd1234","X-Api-Key":"abcd1234"}"#;
    let scanner = Scanner::default().with_limits(Limits { max_hits: 2, ..Limits::default() });
    assert_eq!(scanner.scan(text.as_bytes()).expect("two hits fit").report.findings().len(), 2);
}

#[test]
fn json_after_an_unquoted_header_value_stays() {
    check(r#"{"Cookie": sid=abc123, "a": 1}"#, r#"{"Cookie": sid=[ERK:session-cookie], "a": 1}"#, &[COOKIE]);
    check(r#"{"X-Api-Key": [abc123]}"#, r#"{"X-Api-Key": [[ERK:api-key-header]]}"#, &[API]);
}

/// Brackets that an unquoted value opens itself are part of the secret; only the JSON's own stay.
#[test]
fn brackets_opened_in_an_unquoted_header_value_are_redacted_with_it() {
    for value in ["abc[123]", "abc{123}"] {
        check(&format!(r#"{{"X-Api-Key": [{value}]}}"#), r#"{"X-Api-Key": [[ERK:api-key-header]]}"#, &[API]);
        check(&format!(r#"{{"Authorization": Bearer {value}}}"#), r#"{"Authorization": Bearer [ERK:authorization-header]}"#, &[AUTH]);
        check(&format!(r#"{{"Cookie": a=1; sid={value}}}"#), r#"{"Cookie": a=1; sid=[ERK:session-cookie]}"#, &[COOKIE]);
    }
}

/// The braces of a template are not JSON's.
#[test]
fn a_header_value_that_starts_with_a_template_is_redacted_whole() {
    check(r#""Authorization": Bearer {{ a }}-{{ b }}"#, r#""Authorization": Bearer [ERK:authorization-header]"#, &[AUTH]);
}

/// A quote ends the cookie, so a comma or bracket in front of it is the cookie's and not JSON's.
#[test]
fn a_quoted_cookie_after_a_quoted_header_name_is_redacted_to_its_quote() {
    for value in ["abc123,", "abc123]", "abc123}"] {
        check(&format!(r#"{{"Cookie": sid="{value}"}}"#), r#"{"Cookie": sid="[ERK:session-cookie]"}"#, &[COOKIE]);
    }
}

#[test]
fn a_secret_in_or_near_a_quoted_header_is_found() {
    let mut wrong = Vec::new();
    for &(found, text) in HEADER_TEXTS {
        check_line_reading(text);
        let (redacted, _) = scan(text);
        if redacted.contains(SEC) == found {
            wrong.push(redacted);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

// --- one walk for every assignment syntax (#114) ---------------------------------------------------
// The detectors of a pass share one walk of the assignments. These tests pin that the scan finds
// what it found with one walk per syntax: the same hits, in the same order, under every limit.

/// The walk before #114, one per syntax: pushes the value of each assignment of syntax `want`
/// (unless it is only the scan's placeholders, #112). Stops only once a hit was refused.
fn reference_assignments(input: &[u8], want: Syntax, hits: &mut Hits) {
    let mut lines = Lines::default();
    let mut at = 0;
    while at < input.len() && !hits.overflowed() {
        let Some(token) = next_token(input, at) else { return };
        let end = skip(input, token, is_key_byte);
        at = end;
        let start = after_escape(input, token, end);
        let Some(key) = input.get(start..end).and_then(key_info) else { continue };
        if let Some(found) = assignment(input, start..end, &key, &mut lines) {
            at = at.max(found.resume);
            if found.syntax == want {
                for value in found.value.into_iter().chain(found.list) {
                    push_value(input, value, hits);
                }
            }
        }
    }
}

/// [`Assignment`] as it was before #114: its own walk.
struct ReferenceAssignment(Syntax);

impl Detector for ReferenceAssignment {
    fn kind(&self) -> Kind {
        Assignment(self.0).kind()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        reference_assignments(input, self.0, hits);
    }
}

/// [`ConnectionString`] as it was before #114: its own walk.
struct ReferenceConnectionString;

impl Detector for ReferenceConnectionString {
    fn kind(&self) -> Kind {
        ConnectionString.kind()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        urls(input, true, hits);
        reference_assignments(input, Syntax::Dsn, hits);
    }
}

/// The builtin detectors with each walk of the assignments its own, as before #114.
fn reference_detectors() -> Vec<Box<dyn Detector>> {
    let mut all = crate::formats::detectors();
    all.extend(vec![
        Box::new(Header(HeaderKind::Authorization)) as Box<dyn Detector>,
        Box::new(Header(HeaderKind::ApiKey)),
        Box::new(Header(HeaderKind::Cookie)),
        Box::new(Url),
        Box::new(ReferenceConnectionString),
        Box::new(ReferenceAssignment(Syntax::Json)),
        Box::new(ReferenceAssignment(Syntax::Yaml)),
        Box::new(ReferenceAssignment(Syntax::Env)),
        Box::new(ReferenceAssignment(Syntax::Generic)),
    ]);
    all.extend(crate::entropy::detectors());
    all
}

/// A scan's redacted text, digests left out, and each finding's kind and range.
type Outcome = (String, Vec<(String, Range<usize>)>);

/// What a scan gives, digests left out (each scanner has its own key): the redacted text and each
/// finding's kind and range, or the error.
fn outcome(scanner: &Scanner, input: &[u8]) -> Result<Outcome, ScanError> {
    let scan = scanner.scan(input)?;
    let findings = scan.report.findings().iter().map(|f| (f.kind().to_string(), f.range())).collect();
    Ok((crate::report::without_digests(&scan.redacted), findings))
}

/// The redacted output of a stream fed `input` in `chunk`-byte pieces, digests left out.
fn streamed(scanner: &Scanner, input: &[u8], chunk: usize) -> Result<String, ScanError> {
    let mut stream = scanner.stream();
    let mut out = Vec::new();
    for piece in input.chunks(chunk.max(1)) {
        out.extend(stream.feed(piece)?);
    }
    out.extend(stream.finish()?);
    Ok(crate::report::without_digests(&out))
}

/// `input` scans the same with the shared walk as with one walk per syntax, whole, streamed and at
/// each hit limit in `limits`.
#[track_caller]
fn same_as_reference(name: &str, input: &[u8], chunks: &[usize], limits: &[usize]) {
    let shared = Scanner::default();
    let reference = Scanner::new(reference_detectors());
    assert_eq!(outcome(&shared, input), outcome(&reference, input), "{name}");
    for &chunk in chunks {
        assert_eq!(streamed(&shared, input, chunk), streamed(&reference, input, chunk), "{name}, {chunk}-byte chunks");
    }
    for &max_hits in limits {
        let limits = Limits { max_hits, ..Limits::default() };
        let (shared, reference) = (Scanner::default().with_limits(limits), Scanner::new(reference_detectors()).with_limits(limits));
        assert_eq!(outcome(&shared, input), outcome(&reference, input), "{name}, max_hits {max_hits}");
    }
}

/// A deterministic text of about `len` bytes mixing every assignment syntax with quotes, escapes,
/// comments, templates, connection strings, URLs, headers, CRLF line ends, multi-byte UTF-8 and a
/// line longer than [`MAX_QUOTED`].
fn mixed_text(len: usize) -> Vec<u8> {
    const LINES: &[&str] = &[
        "password=hunter2x\n",
        "export TOKEN=\"abc\\\"123\"\r\n",
        "  api_key: s3cr3t-value # a comment\n",
        "  - token: >\n    folded\n    block\n",
        "{\"password\": \"p\\u00e9ss\", \"token\": \"t\"}\n",
        "{\\\"secret\\\":\\\"inner\\\"}\n",
        "host=db port=5432 password='pa ss' user=me\r\n",
        "Server=db;Pwd={a}}b};User=x\n",
        "postgres://u:pw@db/x https://a:b@c\n",
        "Authorization: Bearer abc.def\nX-Api-Key: k3y\nCookie: sid=s1; theme=dark\n",
        "x password={{ vault.pw }} y=1\n",
        "spring.datasource.password = é-ü-日本\n",
        "PASSWORD=$HOME\nclient_secret => 'r'\n",
        "the password_hint is a word, max_tokens: 5\n",
        "x  PGPASSWORD=hunter2 \"password=inside\" `token: back`\n",
        "password: \"never closed\n",
        "token=日本語の秘密\r\n",
        "no assignment on this line, only prose: a: b\n",
    ];
    let mut out = Vec::with_capacity(len.saturating_add(1 << 17));
    let mut state: u64 = 0x5EED_0114;
    while out.len() < len {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        let pick = usize::try_from(state >> 33).unwrap_or(0);
        out.extend_from_slice(LINES.get(pick.checked_rem(LINES.len()).unwrap_or(0)).copied().unwrap_or_default().as_bytes());
        if pick.checked_rem(97) == Some(0) {
            // A line longer than any bounded read, ending in an assignment.
            out.extend_from_slice(b"x token=");
            out.extend(std::iter::repeat_n(b'a', MAX_QUOTED.saturating_add(10)));
            out.extend_from_slice("é\n".as_bytes());
        }
    }
    out
}

#[test]
fn the_shared_walk_finds_what_one_walk_per_syntax_found_in_the_crates_texts() {
    // This crate's docs, sources and tests are full of every syntax, secret-shaped on purpose.
    for (name, text) in [
        ("README.md", include_str!("../../README.md")),
        ("context.rs", include_str!("../context.rs")),
        ("context/tests.rs", include_str!("tests.rs")),
        ("formats.rs", include_str!("../formats.rs")),
        ("entropy/tests.rs", include_str!("../entropy/tests.rs")),
        ("scan.rs", include_str!("../scan.rs")),
        ("stream.rs", include_str!("../stream.rs")),
        ("whole.json", include_str!("../../report-examples/whole.json")),
        ("transcript.json", include_str!("../../report-examples/transcript.json")),
        ("diff.json", include_str!("../../report-examples/diff.json")),
        ("log.json", include_str!("../../report-examples/log.json")),
    ] {
        same_as_reference(name, text.as_bytes(), &[4096], &[1, 7, 100]);
    }
}

#[test]
fn the_shared_walk_finds_what_one_walk_per_syntax_found_in_a_mixed_text() {
    let text = mixed_text(256 * 1024);
    let (_, findings) = outcome(&Scanner::default(), &text).expect("scans");
    for kind in [JSON, CONN, YAML, ENV, ASSIGN, URL, AUTH, API, COOKIE] {
        assert!(findings.iter().any(|(k, _)| k == kind), "the mixed text has no {kind}");
    }
    // Odd chunk sizes cut CRLF pairs and UTF-8 characters at chunk edges.
    same_as_reference("mixed text", &text, &[4096, 4099, 65_537], &[1, 2, 5, 50, 500, 5000]);
}

#[test]
fn the_shared_walk_keeps_each_syntax_in_input_order() {
    let text = b"password=a1\nPASSWORD=b2\n{\"token\": \"c3\"}\nx token=d4\napi_key: e5\nhost=db password=f6\nPASSWORD=g7\n";
    let mut walk = Vec::new();
    walk_assignments(text, &Anchors::of(text), |syntax, value| {
        walk.push((syntax, String::from_utf8_lossy(text.get(value).unwrap_or_default()).into_owned()));
        false
    });
    let walk: Vec<(Syntax, &str)> = walk.iter().map(|(s, v)| (*s, v.as_str())).collect();
    assert_eq!(
        walk,
        [
            (Syntax::Env, "a1"),
            (Syntax::Env, "b2"),
            (Syntax::Json, "c3"),
            (Syntax::Generic, "d4"),
            (Syntax::Yaml, "e5"),
            (Syntax::Dsn, "f6"),
            (Syntax::Env, "g7"),
        ]
    );
}

#[test]
fn a_walk_is_used_only_for_the_text_it_read() {
    // A sink's pass shared by a detector that reads another text walks that text afresh.
    let (first, second) = (b"x password=one\n".as_slice(), b"x password=two\n".as_slice());
    let mut hits = Hits::new(8);
    Assignment(Syntax::Generic).detect(first, &mut hits);
    Assignment(Syntax::Generic).detect(second, &mut hits);
    assert_eq!(hits.into_ranges(), [11..14, 11..14]);
    let mut hits = Hits::new(8);
    Assignment(Syntax::Generic).detect(first, &mut hits);
    Assignment(Syntax::Generic).detect(b"none here", &mut hits);
    assert_eq!(hits.into_ranges(), vec![11..14]);
}

#[test]
fn a_walk_kept_for_a_small_sink_is_walked_again_for_a_larger_one() {
    let text = "x password=a1 token=b2 secret=c3 ".repeat(4);
    let pass = std::sync::Arc::new(crate::detect::Pass::default());
    let mut small = Hits::new(1).in_pass(pass.clone());
    Assignment(Syntax::Generic).detect(text.as_bytes(), &mut small);
    assert!(small.overflowed());
    let mut large = Hits::new(100).in_pass(pass);
    Assignment(Syntax::Generic).detect(text.as_bytes(), &mut large);
    assert!(!large.overflowed());
    assert_eq!(large.into_ranges().len(), 12);
}

mod props {
    use super::*;
    use tear_pbt::prelude::*;
    use tear_pbt::property;

    /// Pieces of the syntaxes the detectors read, so random sequences make near misses.
    const PIECES: &[&str] = &[
        "password",
        "token",
        "api_key",
        "PASSWORD",
        "Authorization",
        "Cookie",
        "X-Api-Key",
        "sid",
        "host",
        "postgres",
        "https",
        "://",
        "=",
        ":",
        ": ",
        " ",
        "\n",
        "\r\n",
        "  ",
        "- ",
        "\"",
        "'",
        "`",
        "\\",
        "\\\n",
        "|",
        ">",
        "#",
        "@",
        ";",
        ",",
        "{",
        "}",
        "[",
        "]",
        "(",
        "$",
        "<",
        "abc123",
        "hunter2",
        "[ERK:json-secret:0a1b2c3d]",
        "Bearer ",
        "\"tokens\":[",
        "\"name\":\"",
        "\"value\":\"",
        "\",",
        "export ",
        "é",
    ];

    /// Pieces around headers, so random sequences make JSON, code and near misses of both.
    const HEADER_PIECES: &[&str] = &[
        "{",
        "}",
        "[",
        "]",
        ",",
        ":",
        "\"",
        "'",
        "`",
        "\\\"",
        "\\",
        "\\r\\n",
        "\n",
        " ",
        "; ",
        "(",
        "<",
        "$",
        "{{",
        "}}",
        "\"cookie\":",
        "\"cookie\":{",
        "\"set-cookie\":[",
        "'cookie':{",
        "`cookie`:[",
        "\\\"cookie\\\":[",
        "cookie: ",
        "[]string{",
        "\"raw\":",
        "raw: ",
        "\"value\":\"",
        "\"name\":\"password\",",
        "\"name\":\"cookie\",",
        "Set-Cookie: ",
        "Cookie: theme=1",
        "\"theme=1; Path=/\"",
        "null",
        "12",
        "sid=abcd1234",
        "sid=abcd1234;",
        "\"sid=abcd1234\"",
        "'sid=abcd1234'",
        "\\\"sid=abcd1234\\\"",
        "\"Authorization\":",
        "\"Authorization\":{",
        "Bearer abcd1234",
        "\"Bearer abcd1234\"",
        "\"X-Api-Key\":",
        "abcd1234",
        "é",
    ];

    fn text_gen() -> Gen<Vec<usize>> {
        gens::vec(gens::usize_range(0..=PIECES.len().saturating_sub(1)), 0..=40)
    }

    fn text(pieces: &[usize]) -> String {
        pieces.iter().map(|&i| PIECES.get(i).copied().unwrap_or_default()).collect()
    }

    /// Any mix of the syntaxes scans without panicking, and redacting the output again changes
    /// nothing.
    #[test]
    fn redaction_is_idempotent_on_any_mix_of_syntaxes() {
        property(text_gen(), |_cx, pieces: Vec<usize>| {
            let input = text(&pieces);
            let once = Scanner::default().scan(input.as_bytes()).expect("scans");
            let twice = Scanner::default().scan(&once.redacted).expect("scans");
            prop_assert_eq!(String::from_utf8_lossy(&twice.redacted), String::from_utf8_lossy(&once.redacted));
        })
        .check();
    }

    /// Whatever stands around a header, the scan covers all that the reading of the line alone covered.
    #[test]
    fn no_header_the_line_gives_is_lost() {
        let last = HEADER_PIECES.len().saturating_sub(1);
        property(gens::vec(gens::usize_range(0..=last), 0..=16), |_cx, pieces: Vec<usize>| {
            let text: String = pieces.iter().filter_map(|&i| HEADER_PIECES.get(i).copied()).collect();
            check_line_reading(&text);
        })
        .check();
    }

    /// Every assignment detector pushes the same values in the same order with the shared walk as
    /// with its own, and overflows at the same push, whatever the mix and the sink's room.
    #[test]
    fn the_shared_walk_pushes_what_one_walk_per_syntax_pushed() {
        property(text_gen(), |_cx, pieces: Vec<usize>| {
            let input = text(&pieces);
            for room in [0, 1, 2, 3, usize::MAX] {
                let pass = std::sync::Arc::new(crate::detect::Pass::default());
                for syntax in [Syntax::Dsn, Syntax::Json, Syntax::Yaml, Syntax::Env, Syntax::Generic] {
                    let mut shared = Hits::new(room).in_pass(pass.clone());
                    assignments(input.as_bytes(), syntax, &mut shared);
                    let mut reference = Hits::new(room);
                    reference_assignments(input.as_bytes(), syntax, &mut reference);
                    prop_assert_eq!(shared.overflowed(), reference.overflowed());
                    prop_assert_eq!(shared.into_ranges(), reference.into_ranges());
                }
            }
        })
        .check();
    }

    /// The default scanner finds and redacts the same with the shared walk as with one walk per
    /// syntax, whole and at small hit limits.
    #[test]
    fn the_shared_walk_scans_like_one_walk_per_syntax() {
        property(text_gen(), |_cx, pieces: Vec<usize>| {
            let input = text(&pieces);
            prop_assert_eq!(
                outcome(&Scanner::default(), input.as_bytes()),
                outcome(&Scanner::new(reference_detectors()), input.as_bytes())
            );
            let limits = Limits { max_hits: 2, ..Limits::default() };
            let shared = Scanner::default().with_limits(limits);
            let reference = Scanner::new(reference_detectors()).with_limits(limits);
            prop_assert_eq!(outcome(&shared, input.as_bytes()), outcome(&reference, input.as_bytes()));
        })
        .check();
    }

    /// Every hit is inside the input and not empty, whatever the bytes.
    #[test]
    fn hits_are_valid_ranges_on_any_bytes() {
        property(gens::bytes_len(0..=96), |_cx, input: Vec<u8>| {
            for detector in detectors() {
                let mut hits = Hits::new(usize::MAX);
                detector.detect(&input, &mut hits);
                for range in hits.into_ranges() {
                    prop_assert!(range.start < range.end && range.end <= input.len());
                }
            }
        })
        .check();
    }
}

// --- #151: text the hook denied that holds no secret, and a literal in each of the same places -------

#[test]
fn issue_151_the_access_of_a_workflow_to_an_oidc_token_is_no_hit() {
    for text in [
        "permissions:\n  id-token: write\n",
        "permissions:\n  id-token: write # for OIDC\n  contents: read\n",
        "permissions:\n  id-token: \"write\"\n",
        "permissions: { id-token: write }",
        r#"{"permissions": {"id-token": "write"}}"#,
        "id-token: read\n",
        "id-token: none\n",
    ] {
        clean(text);
    }
    let y = "[ERK:yaml-secret]";
    for value in ["hunter2x", "writer", "Write", "write2", "write,read"] {
        check(&format!("permissions:\n  id-token: {value}\n"), &format!("permissions:\n  id-token: {y}\n"), &[YAML]);
    }
    check("permissions: { id-token: hunter2x }", "permissions: { id-token: [ERK:secret-assignment] }", &[ASSIGN]);
    // Under any other name the word may be the secret.
    for key in ["password", "token", "id_token", "my-id-token"] {
        check(&format!("{key}: write\n"), &format!("{key}: {y}\n"), &[YAML]);
    }
}

#[test]
fn issue_151_a_type_in_a_one_line_rust_declaration_is_no_hit() {
    for text in [
        "pub struct Frame { node: u32, token: TokenIndex }",
        "pub fn new(token: Option<Secret>) -> Self {",
        "struct Frame { token: TokenIndex }\n",
        "    pub(crate) struct Frame<'a, T> { name: &'a T, at: (u8, u8), pub token: TokenId }\n",
        "pub(super) const fn f<T>(self, mut token: Token, api_key: ApiKey, n: u8) {}\n",
        "async fn login(user: &str, password: Arc<Vec<u8>>)\n",
        "fn f(token: u32) {}",
    ] {
        clean(text);
    }
}

#[test]
fn issue_151_a_literal_in_a_rust_declaration_is_a_hit() {
    let r = "[ERK:secret-assignment]";
    let key = format!("ghp_{}", "aB3".repeat(12));
    for (head, tail) in [("pub struct Frame { node: u32, token: ", " }"), ("pub fn new(token: ", ") -> Self {")] {
        for value in [
            "hunter2x",
            "Hunter",
            "TokenHunter2",
            "SECRETHunter",
            "TokenXkQmRz",
            "token_index",
            "Token.Index",
            "Option<Hunter2>",
            "Option<hunter>",
            "Option<Secret>x",
            "Option<Secret",
            "TokenOfTheVeryLongName",
            "TokenOneTwoSixTen",
        ] {
            check(&format!("{head}{value}{tail}"), &format!("{head}{r}{tail}"), &[ASSIGN]);
        }
        check(&format!("{head}\"TokenIndex\"{tail}"), &format!("{head}\"{r}\"{tail}"), &[ASSIGN]);
        check(&format!("{head}{key}{tail}"), &format!("{head}[ERK:github-pat]{tail}"), &["github-pat"]);
    }
}

#[test]
fn issue_151_a_type_name_outside_a_rust_declaration_is_a_hit() {
    let r = "[ERK:secret-assignment]";
    for head in [
        "x token: ",
        "login { node: 1, token: ",
        "structure { token: ",
        "fn f() { login(token: ",
        "struct A { a: u8 } b { token: ",
        "struct A { a: \"x\", token: ",
        "struct A { a: B(token: ",
        "struct A { a: B(u8, token: ",
        "fn f(a: u8), token: ",
        "struct A { my token: ",
        "fn f(a: u8, token=",
        "struct { token: ",
        "struct A\n{ token: ",
    ] {
        check(&format!("{head}SecretToken"), &format!("{head}{r}"), &[ASSIGN]);
    }
    // More after the value than the end of a field.
    check("fn f(token: SecretToken;hunter)", &format!("fn f(token: {r};hunter)"), &[ASSIGN]);
    check("struct A { token: SecretToken] }", &format!("struct A {{ token: {r}] }}"), &[ASSIGN]);
    // A line that starts too far before the key to be read.
    let far = format!("struct A {{ {}: u8, token: ", "a".repeat(300));
    check(&format!("{far}SecretToken }}"), &format!("{far}{r} }}"), &[ASSIGN]);
    // The 257 bytes read before the key start with `struct`, but the line does not.
    let cut = format!("struct A {{ {}: u8, ", "a".repeat(240));
    assert_eq!(cut.len(), 257);
    check(&format!("x {cut}token: SecretToken }}"), &format!("x {cut}token: {r} }}"), &[ASSIGN]);
}

#[test]
fn issue_151_a_command_that_prints_a_token_kept_elsewhere_is_no_hit() {
    for text in [
        "export GH_TOKEN=\"$(gh auth token)\"",
        "export GH_TOKEN=$(gh auth token)\n",
        "GH_TOKEN=`gh auth token`\n",
        "curl -H \"Authorization: Bearer $(gh auth token)\" https://example.com",
    ] {
        clean(text);
    }
    let r = "[ERK:env-secret]";
    for value in [
        "hunter2x",
        "$(gh auth token)hunter2x",
        "hunter2x$(gh auth token)",
        "$(gh auth token hunter2x)",
        "$(gh auth token; echo hunter2x)",
        "$(gh auth token || echo hunter2x)",
        "$(gh auth hunter2x)",
        "$(echo hunter2x)",
    ] {
        check(&format!("export GH_TOKEN=\"{value}\""), &format!("export GH_TOKEN=\"{r}\""), &[ENV]);
        check(&format!("export GH_TOKEN={value}\n"), &format!("export GH_TOKEN={r}\n"), &[ENV]);
    }
}

#[test]
fn adversarial_rust_declarations_scan_in_linear_time() {
    scans_in_linear_time(&["token: Token, ", "struct A { token: Token, ", "fn f(token: Option<Token>, "]);
}

// --- #154: what the hook still denied after #151, and a literal in each of the same places ----------

#[test]
fn issue_154_a_type_in_a_struct_over_several_lines_is_no_hit() {
    for text in [
        "pub struct Frame {\n    node: u32,\n    token: TokenIndex,\n}\n",
        "pub struct Frame {\r\n    pub token: TokenIndex,\r\n    pub(crate) api_key: ApiKey\r\n}\r\n",
        "    struct Frame<'a, T> {\n        name: &'a [T; 32],\n\n        /// The secret: \"x\"\n        #[serde(rename = \"t\")]\n        token: Option<Secret>,\n    }\n",
        "struct A {\n    f: Box<dyn Fn(u8) + Send>, // why: x\n    m: std::sync::Arc<u8>,\n    pub token: Secret, // of the node\n    password: String,\n",
        "struct A {\n    token: Uuid,\n    pub secret: auth::Token,\n    api_key: Option<crate::auth_keys::ApiKey>\n}",
    ] {
        clean(text);
    }
}

#[test]
fn issue_154_a_literal_in_a_struct_over_several_lines_is_a_hit() {
    let key = format!("ghp_{}", "aB3".repeat(12));
    let head = "pub struct Frame {\n    node: u32,\n";
    for value in [
        "hunter2x",
        "Hunter",
        "TokenHunter2",
        "token_index",
        "Option<Hunter2>",
        "auth::Hunter",
        "auth::Token::hunter2x",
        "hunter2x::Token",
        "Auth::Token",
        "a::b::c::d::Token",
        "::Token",
        "auth:Token",
        "auth::",
    ] {
        check(&format!("{head}    token: {value}\n}}\n"), &format!("{head}    token: [ERK:yaml-secret]\n}}\n"), &[YAML]);
        check(&format!("{head}    pub token: {value},\n}}\n"), &format!("{head}    pub token: [ERK:secret-assignment],\n}}\n"), &[ASSIGN]);
    }
    check(&format!("{head}    token: {key}\n}}\n"), &format!("{head}    token: [ERK:github-pat]\n}}\n"), &["github-pat"]);
    check(&format!("{head}    token: \"SecretToken\"\n"), &format!("{head}    token: \"[ERK:yaml-secret]\"\n"), &[YAML]);
    // More on the line than the field.
    check(&format!("{head}    token: SecretToken,hunter2x\n"), &format!("{head}    token: [ERK:yaml-secret]\n"), &[YAML]);
    check(
        &format!("{head}    pub token: SecretToken, hunter\n"),
        &format!("{head}    pub token: [ERK:secret-assignment], hunter\n"),
        &[ASSIGN],
    );
}

#[test]
fn issue_154_a_type_name_on_a_line_in_no_struct_is_a_hit() {
    for head in [
        "",
        "Frame {\n",
        "enum Frame {\n",
        "let a = Frame {\n",
        "x struct Frame {\n",
        "struct Frame { // x\n",
        "struct Frame { a: B {\n",
        "struct Frame(u8) {\n",
        "fn f(\n",
        "struct Frame {\n}\n",
        "struct Frame { a: u8,\n",
        "struct Frame {\n    user: bob,\n",
        "struct Frame {\n    user: \"Bob\",\n",
        "struct Frame {\n    user: Bob\n",
        "struct Frame {\n    user = Bob,\n",
        "struct Frame {\n    login\n",
        "struct Frame {\n# x\n",
    ] {
        check(&format!("{head}token: SecretToken"), &format!("{head}token: [ERK:yaml-secret]"), &[YAML]);
    }
    let head = "struct Frame {\n";
    check(&format!("{head}- token: SecretToken"), &format!("{head}- token: [ERK:yaml-secret]"), &[YAML]);
    check(&format!("{head}let token: SecretToken"), &format!("{head}let token: [ERK:secret-assignment]"), &[ASSIGN]);
}

#[test]
fn issue_154_a_plain_type_on_a_line_of_its_own_is_no_hit() {
    for of in ["Uuid", "auth::Token", "String", "Option<Secret>", "Arc<crate::auth::Token>"] {
        for (head, tail) in [
            ("", ""),
            ("", "\n"),
            ("    ", ",\n"),
            ("    pub ", ",\r\n"),
            ("    pub(crate) ", ", // why\n"),
            ("fn new(\n    a: u8,\n    ", ",\n) {}\n"),
        ] {
            clean(&format!("{head}token: {of}{tail}"));
        }
    }
}

#[test]
fn issue_154_a_literal_on_a_line_of_its_own_is_a_hit() {
    let key = format!("ghp_{}", "aB3".repeat(12));
    for value in [
        "hunter2x",
        "SecretToken",
        "Uuid2",
        "uuid",
        "UUID",
        "Uuid-hunter",
        "Uuid,hunter2x",
        "auth::Hunter",
        "auth::hunter2x",
        "auth::Token2",
        "hunter2x::Token",
        "auth::Token::hunter2x",
        "a::b::c::d::Token",
        "::Token",
        "auth:Token",
        "Option<hunter2x>",
        "Option<Hunter>",
        "Hunter<Uuid>",
        "Option<Secret>hunter2x",
    ] {
        check(&format!("token: {value}\n"), "token: [ERK:yaml-secret]\n", &[YAML]);
        assert_eq!(scan(&format!("    pub token: {value},\n")).1, [ASSIGN], "{value}");
    }
    check(&format!("token: {key}\n"), "token: [ERK:github-pat]\n", &["github-pat"]);
    check(&format!("token: {key},\n"), "token: [ERK:yaml-secret]\n", &[YAML]);
    // Not a field alone on its line, or not after a `: `.
    for text in ["token=Uuid\n", "token: \"Uuid\"\n", "- token: Uuid\n", "TOKEN=auth::Token\n"] {
        assert_eq!(scan(text).1.len(), 1, "{text}");
    }
}

#[test]
fn issue_212_a_primitive_on_a_line_of_its_own_is_no_hit() {
    for of in super::PRIMITIVES {
        let of = std::str::from_utf8(of).expect("a name");
        for (head, tail) in
            [("", ""), ("", ",\n"), ("    pub ", ",\r\n"), ("    pub(crate) ", ", // why\n"), ("fn new(\n    a: u8,\n    ", ",\n) {}\n")]
        {
            clean(&format!("{head}token: {of}{tail}"));
        }
    }
    // Not such a type, though it looks like one.
    for value in ["u33", "U32", "u32x", "u32-hunter", "u32,hunter2x", "int", "u32::hunter2x"] {
        check(&format!("token: {value}\n"), "token: [ERK:yaml-secret]\n", &[YAML]);
        assert_eq!(scan(&format!("    pub token: {value},\n")).1, [ASSIGN], "{value}");
    }
    // Not a field alone on its line, or not after a `: `.
    for text in ["token=u32\n", "token: \"u32\"\n", "- token: u32\n"] {
        assert_eq!(scan(text).1.len(), 1, "{text}");
    }
}

#[test]
fn issue_154_a_struct_that_starts_too_far_above_is_not_read() {
    // The `struct` starts `far` bytes above the line; 8 KiB and more is too far. A field asked about
    // before, nearer to it, changes nothing.
    for first in ["", "    token: Token,\n"] {
        for (far, near) in [(8191, true), (8192, false), (8193, false)] {
            let start = format!("{}struct A {{\n{first}", "x\n".repeat(9000));
            let pad = far - (start.len() - 18_000) - 3;
            let text = format!("{start}//{}\n    token: SecretToken,\n", "a".repeat(pad));
            assert_eq!(scan(&text).1.is_empty(), near, "{far} {first:?}");
        }
    }
}

#[test]
fn issue_154_a_known_type_or_a_path_in_a_one_line_declaration_is_no_hit() {
    let r = "[ERK:secret-assignment]";
    for (head, tail) in [("pub struct Frame { node: u32, token: ", " }"), ("pub fn new(token: ", ") -> Self {")] {
        for of in ["Uuid", "auth::Token", "uuid::Uuid", "Option<crate::auth::Token>", "std::string::String"] {
            clean(&format!("{head}{of}{tail}"));
        }
        for value in ["uuid", "Uuid2", "auth::Hunter", "hunter2x::Token", "a::b::c::d::Token"] {
            check(&format!("{head}{value}{tail}"), &format!("{head}{r}{tail}"), &[ASSIGN]);
        }
    }
    // A default value is none in Rust: the text is something else.
    check("fn f(a: u8 = 1, token: SecretToken", &format!("fn f(a: u8 = 1, token: {r}"), &[ASSIGN]);
    check("struct A { a: u8; token: SecretToken", &format!("struct A {{ a: u8; token: {r}"), &[ASSIGN]);
}

#[test]
fn issue_154_a_token_command_before_a_command_is_no_hit() {
    for text in [
        "GH_TOKEN=$(gh auth token) cmd",
        "GH_TOKEN=$(gh auth token) gh pr view 154 --json body,title --repo owner/repo\n",
        "export GH_TOKEN=$(gh auth token) && gh pr list | wc -l\n",
        "GH_TOKEN=`gh auth token` gh pr create --title 'a b' --body \"c d\"\n",
        "cd x && GH_TOKEN=$(gh auth token) cmd",
    ] {
        clean(text);
    }
    let r = "[ERK:env-secret]";
    let key = format!("ghp_{}", "aB3".repeat(12));
    check("GH_TOKEN=hunter2x cmd\n", &format!("GH_TOKEN={r}\n"), &[ENV]);
    // The whole line, as it starts at the variable's value.
    check(&format!("GH_TOKEN={key} cmd\n"), &format!("GH_TOKEN={r}\n"), &[ENV]);
    for rest in [
        "hunter2x",
        "cmd hunter2x",
        "curl -u bob:hunter",
        "cmd --password hunter",
        "cmd --pwd=hunter",
        "DB_PASSWORD=hunter cmd",
        "cmd p@ss!word",
        "cmd $(echo hunter)",
        "cmd \\\nhunter2x",
        "|| echo hunter",
    ] {
        check(&format!("GH_TOKEN=$(gh auth token) {rest}\n"), &format!("GH_TOKEN={r}\n"), &[ENV]);
    }
    check(&format!("GH_TOKEN=$(gh auth token) cmd {key}\n"), &format!("GH_TOKEN={r}\n"), &[ENV]);
    // Any other name may be that of a `.properties` line.
    check("token=$(gh auth token) cmd\n", &format!("token={r}\n"), &[ENV]);
}

#[test]
fn issue_154_a_token_command_as_a_flag_is_no_hit() {
    for text in [
        "--token=$(gh auth token)",
        "gh api --token=$(gh auth token) user\n",
        "gh api --token=\"$(gh auth token)\" user\n",
        "(gh api --token=$(gh auth token))",
        "gh api --token=`gh auth token`; ls",
        "run: 'gh api --token=$(gh auth token)'\n",
        "gh api \"--token=$(gh auth token)\" user",
        "{\"run\": \"gh api --token=$(gh auth token)\", \"a\": \"b\"}",
        "[\"--token=$(gh auth token)\"]",
    ] {
        clean(text);
    }
    let r = "[ERK:secret-assignment]";
    let key = format!("ghp_{}", "aB3".repeat(12));
    check("gh api --token=hunter2x user", &format!("gh api --token={r} user"), &[ASSIGN]);
    check(&format!("gh api --token={key} user"), "gh api --token=[ERK:github-pat] user", &["github-pat"]);
    for joined in [
        "$(gh auth token)hunter2x",
        "$(gh auth token),hunter2x",
        "$(gh auth token)\"hunter2x\"",
        "$(gh auth token)\" hunter2x\"",
        "$(gh auth token)'hunter 2x'",
        "\"$(gh auth token)\"hunter2x",
        "\"$(gh auth token)\"'hunter 2x'",
        "`gh auth token`hunter2x",
        "$(gh auth token)\"hunter2x",
        "\"$(gh auth token)\"'hunter2x",
    ] {
        check(&format!("gh api --token={joined} user"), &format!("gh api --token={r} user"), &[ASSIGN]);
        check(&format!("gh api --token={joined}"), &format!("gh api --token={r}"), &[ASSIGN]);
    }
    check("gh api --token=$(gh auth token)\\\nhunter2x", &format!("gh api --token={r}\\\nhunter2x"), &[ASSIGN]);
    check("gh api \"--token=$(gh auth token)\"hunter2x", &format!("gh api \"--token={r}"), &[ASSIGN]);
    for command in ["$(echo hunter2x)", "$(gh auth token hunter2x)", "\"$(gh auth token; echo hunter2x)\""] {
        assert_eq!(scan(&format!("gh api --token={command}")).1, [ASSIGN], "{command}");
    }
    // Too far into its line to tell whether the quote closes one.
    let long = "a ".repeat(600);
    assert_eq!(scan(&format!("\"{long}--token=$(gh auth token)\"")).1, [ASSIGN]);
    clean(&format!("{long}\n\"--token=$(gh auth token)\""));
    // What looks joined may hold the next assignment, which is read as before.
    let text = "x --token=`gh auth token`\", \"a\": \"b\"}GH_TOKEN=\"hunter 2x";
    assert!(!scan(text).0.contains("2x"), "{text}");
    // The next assignment on the line is read as before.
    check("gh --token=$(gh auth token) --password=hunter2x", &format!("gh --token=$(gh auth token) --password={r}"), &[ASSIGN]);
}

#[test]
fn issue_154_what_the_shell_joins_to_a_quoted_env_value_is_part_of_it() {
    let r = "[ERK:env-secret]";
    for value in ["\"$(gh auth token)\"hunter2x", "\"${X}\"hunter2x", "\"$X\"'hunter 2x'", "'abc'hunter2x", "\"${X}\",hunter2x"] {
        check(&format!("GH_TOKEN={value}\n"), &format!("GH_TOKEN={r}\n"), &[ENV]);
        // Its placeholder has no quotes, so the value then runs to the line end.
        check(&format!("export GH_TOKEN={value} cmd\n"), &format!("export GH_TOKEN={r}\n"), &[ENV]);
    }
    for text in
        ["GH_TOKEN=\"${X}\"; cmd", "GH_TOKEN=\"${X}\" cmd", "GH_TOKEN=\"${X}\",\n", "(\nGH_TOKEN=\"${X}\")", "GH_TOKEN=\"${X}\"\r\n"]
    {
        clean(text);
    }
}

#[test]
fn issue_154_an_oidc_permission_is_set_after_a_colon() {
    check("- id-token=write;hunter2x", "- id-token=[ERK:secret-assignment];hunter2x", &[ASSIGN]);
    check("id-token=write\n", "id-token=[ERK:secret-assignment]\n", &[ASSIGN]);
}

#[test]
fn adversarial_struct_bodies_and_token_commands_scan_in_linear_time() {
    scans_in_linear_time(&[
        "token: Token,\n",
        "pub token: Token,\n",
        "pub token: Token, ",
        "struct A {\n token: Token,\n",
        "GH_TOKEN=$(gh auth token) a\n",
        "GH_TOKEN=$(gh auth token) ",
        "--token=$(gh auth token)\" ",
        "--token=$(gh auth token)'a",
        "--token=$(gh auth token)x",
        "GH_TOKEN=\"a\"'\n",
    ]);
    // One `struct` far above many fields: each line is read back over once.
    let read = |lines: usize| {
        let text = format!("struct A {{\n{}", "token: Token,\n".repeat(lines));
        crate::work::of(|| drop(Walk::of(text.as_bytes(), &Anchors::of(text.as_bytes()), usize::MAX, |_| false)))
    };
    let (few, many) = (read(100), read(500));
    assert!(many < few.saturating_mul(6), "{few} bytes read for 100 lines, {many} for 500");
}

/// The walks skip a word without a hint, so a name with none would never be read.
#[test]
fn every_header_name_and_secret_key_word_holds_a_hint() {
    let holds = |word: &[u8], hints: &[&[u8]]| hints.iter().any(|h| word.windows(h.len()).any(|w| w == *h));
    for (name, _) in HEADERS {
        assert!(holds(name, crate::anchors::HEADER_HINTS), "{}", String::from_utf8_lossy(name));
    }
    for word in SECRET_WORDS.iter().chain(SECRET_AFTER_A_WORD).chain(SECRET_SUFFIXES).chain(&[KEY_WORD]) {
        assert!(holds(word.as_bytes(), SECRET_HINTS), "{word}");
    }
}
