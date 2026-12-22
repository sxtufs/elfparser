//! Standalone MCP server for the elftrace analysis engine.
//!
//! Desktop clients launch this on stdio; `--http` serves the same tools over
//! Streamable HTTP at `http://<addr>/mcp`.

use elftrace::mcp;

const DEFAULT_HTTP_ADDR: &str = "127.0.0.1:8765";

fn main() {
    let mut http: Option<String> = None;
    let mut token: Option<String> = None;
    let mut home: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            print_help();
            return;
        }
        if arg == "--version" || arg == "-V" {
            println!("elftrace-mcp {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        if let Some(addr) = arg.strip_prefix("--http=") {
            http = Some(addr.to_string());
            continue;
        }
        if arg == "--http" {
            http = Some(args.next().unwrap_or_else(|| DEFAULT_HTTP_ADDR.to_string()));
            continue;
        }
        if let Some(tok) = arg.strip_prefix("--token=") {
            token = Some(tok.to_string());
            continue;
        }
        if arg == "--token" {
            token = args.next();
            continue;
        }
        if let Some(dir) = arg.strip_prefix("--home=") {
            home = Some(dir.to_string());
            continue;
        }
        if arg == "--home" {
            home = args.next();
            continue;
        }
        eprintln!("elftrace-mcp: unknown argument '{arg}'");
        print_help();
        std::process::exit(2);
    }

    if let Some(dir) = home {
        mcp::set_home_dir(Some(dir));
    }

    let result = match http {
        Some(addr) => mcp::serve_http_with_options(&addr, token.as_deref()),
        None => mcp::serve_stdio(),
    };
    if let Err(e) = result {
        eprintln!("elftrace-mcp: {e}");
        std::process::exit(1);
    }
}

fn print_help() {
    println!(
        "elftrace-mcp {} - static analysis, emulation and patching for ELF files\n\
and Hermes bundles over MCP\n\n\
USAGE:\n    \
    elftrace-mcp                 serve MCP on stdin/stdout (what desktop clients spawn)\n    \
    elftrace-mcp --http [ADDR]   serve Streamable HTTP at http://ADDR/mcp\n                                 \
(ADDR defaults to {DEFAULT_HTTP_ADDR})\n\n\
OPTIONS:\n    \
    --token <TOKEN>              require bearer token authentication for HTTP requests\n    \
    --home <DIR>                 confine tool file access to DIR\n    \
    -h, --help                   print help\n    \
    -V, --version                print version\n\n\
Tools ({}): {}\n\
Write tools ({}): `patch`/`undo` change the in-memory image, `save`/`hbc_save`\n\
persist it to a new file; everything else is read-only.",
        env!("CARGO_PKG_VERSION"),
        mcp::TOOL_NAMES.len(),
        mcp::TOOL_NAMES.join(", "),
        mcp::WRITE_TOOLS.join(", ")
    );
}
