//! `sqlx::migrate!` embeds the migrations, but cargo does not see that it reads
//! them, so a new file alone would not cause a rebuild.

fn main() {
    println!("cargo:rerun-if-changed=migrations");
}
