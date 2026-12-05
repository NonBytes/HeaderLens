use headerlens_lib::cli_report::{
    cli_usage, compute_http_score, generate_html_report, generate_sarif_report, parse_cli_args,
    OutputFormat,
};
use headerlens_lib::generate_markdown_report;
use headerlens_lib::scanner::{scan_url, ScanOptions};
use headerlens_lib::tls_scanner::{generate_tls_markdown_report, scan_tls_with_options};
use std::process;

#[tokio::main]
async fn main() {
    let args = match parse_cli_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {}\n\n{}", e, cli_usage());
            process::exit(1);
        }
    };

    if args.help {
        println!("{}", cli_usage());
        return;
    }

    if args.tls {
        let tls = scan_tls_with_options(
            &args.target,
            args.starttls.as_deref(),
            Some(args.pqc_mode.as_str()),
        )
        .await;

        let output = match args.format {
            OutputFormat::Json => match serde_json::to_string_pretty(&tls) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Error serializing JSON: {}", e);
                    process::exit(1);
                }
            },
            OutputFormat::Markdown => generate_tls_markdown_report(&tls),
            OutputFormat::Html => generate_html_report(None, Some(&tls)),
            OutputFormat::Sarif => generate_sarif_report(None, Some(&tls)),
        };

        println!("{}", output);

        if let Some(err) = &tls.error {
            eprintln!("Scan error: {}", err);
            process::exit(1);
        }

        if let Some(min_score) = args.min_score {
            if tls.score < min_score {
                eprintln!(
                    "Score {} is below minimum threshold {}",
                    tls.score, min_score
                );
                process::exit(1);
            }
        }
    } else {
        let http = scan_url(ScanOptions {
            url: args.target.clone(),
            follow_redirects: true,
            custom_headers: Vec::new(),
        })
        .await;

        let output = match args.format {
            OutputFormat::Json => match serde_json::to_string_pretty(&http) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Error serializing JSON: {}", e);
                    process::exit(1);
                }
            },
            OutputFormat::Markdown => generate_markdown_report(&http),
            OutputFormat::Html => generate_html_report(Some(&http), None),
            OutputFormat::Sarif => generate_sarif_report(Some(&http), None),
        };

        println!("{}", output);

        if let Some(err) = &http.error {
            eprintln!("Scan error: {}", err);
            process::exit(1);
        }

        if let Some(min_score) = args.min_score {
            let score = compute_http_score(&http);
            if score < min_score {
                eprintln!("Score {} is below minimum threshold {}", score, min_score);
                process::exit(1);
            }
        }
    }
}
