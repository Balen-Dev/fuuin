fn main() {
    let wants_version = std::env::args().skip(1).any(|a| a == "--version");
    if wants_version {
        println!("fuuin {}", fuuin::fuuin_version());
    }
}
