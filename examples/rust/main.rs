fn main() -> Result<(), qtala::Error> {
    let kp = qtala::keypair()?;
    let ct = qtala::encrypt(&kp.public, b"hello qtala")?;
    let pt = qtala::decrypt(&kp.secret, &ct)?;
    println!("{}", String::from_utf8_lossy(&pt));
    Ok(())
}
