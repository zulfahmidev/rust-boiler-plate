fn main() {
    // `sqlx::migrate!` embeds this directory; without this line new files would go unnoticed.
    println!("cargo:rerun-if-changed=migrations");
}
