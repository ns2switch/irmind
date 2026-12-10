fn main() -> irmind_verified_text_index_prototype::signed_probe::Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    irmind_verified_text_index_prototype::signed_probe::run(&args)
}
