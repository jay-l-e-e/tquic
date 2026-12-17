fn main() {
  println!(r#"cargo::rustc-check-cfg=cfg(feature, values("cbindgen"))"#);
}
