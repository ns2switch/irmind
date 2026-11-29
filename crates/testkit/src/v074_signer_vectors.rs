/// Deterministic Ed25519 vectors independently generated with OpenSSL from
/// synthetic v0.7.4 signer seeds, over the message `synthetic case`.
pub const fn v074_signer_vectors() -> [(&'static str, [u8; 32], &'static str, &'static str); 2] {
    [
        (
            "analyst",
            [0x61; 32],
            "af06a3e3291714e4f356c19c9b15cd1951ec6e6662aa77be07547f289383341d",
            "8a51dc184cd0c1ce4bb63b75c918693d8172dade8866bff611310c5bd3f64e98390220824b452b78e17a7ff0611967040b5a6e6c852d49f9ca02825b40bbec0a",
        ),
        (
            "agent:synthetic",
            [0x62; 32],
            "2df04125f0015afb47ce853aef8772094ff9498c14cb1b9e12973c2927da0fa6",
            "5c27c1444144322f45f8c28b7663c13d29f69aa805fc13f50630fe490cfd60aa586315baea277c8eae7b133cb3a1e7d049a4b9816006ebf61a939631e8483b0f",
        ),
    ]
}
