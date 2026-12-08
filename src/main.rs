use anyhow::{bail, Result};

const USAGE: &str = "Usage: anton scan <root-relative-file|--quick|--full>";

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => println!("{USAGE}"),
        [option] if option == "--help" || option == "-h" => println!("{USAGE}"),
        [command, path] if command == "scan" => {
            let Some(path) = path.to_str() else {
                bail!("scan path must be UTF-8");
            };
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?
                .block_on(anton::local_service::scan_client(path))?;
        }
        _ => {
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    }
    Ok(())
}
