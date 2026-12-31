mod platform;

fn main() -> anyhow::Result<()> {
    let short = platform::check()?;
    println!("Tracepoint layouts supported, short fork layout = {short}");
    Ok(())
}
