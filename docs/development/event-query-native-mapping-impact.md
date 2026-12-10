# Native mapping impact of the `event_query` policy proposal

This preview keeps case 8, V12 and the mapper projections. Registering the
read-only tool and checking its time scope changes three inputs to the shared
`irmind-domain` closure. The preview has no release or deployment.

The baseline is the signed v0.8.4 distribution rehearsal at `9f1e1c85`. The
comparison starts with its five independently compiled observations. It verifies
the old SHA-256 for each changed source path, substitutes only the proposed file
digests and re-encodes the observations with the production V2 codec. Toolchain,
settings, roots, edges, features, versions and all other file inputs stay fixed.
The runtime binaries have not been rebuilt for this preview. A native release
rehearsal must confirm these inputs after approval.

| Target | Closures affected |
| --- | ---: |
| linux-x86_64 | 20/20 |
| linux-aarch64 | 20/20 |
| macos-x86_64 | 20/20 |
| macos-aarch64 | 20/20 |
| windows-x86_64 | 20/20 |

The shared canonical manifest digest binds all five observed destination
closures. These are the SHA-256 digests of the canonical manifests.

| Mapping | v0.8.4 | Proposed |
| --- | --- | --- |
| cloud-flow | `0e348f4872ee0bdacdf34f601d799c8c3c26f7e05be90ea10d096e6cad67980a` | `1b43633c9d4abf0243478d6ec92ffa13db14c06b667414de7496b56c6aebf6fe` |
| defender | `7753f43dc9d03fb4f2151b353517387580ba0fc02e02e3e034f3bacc3d304f87` | `328c32a76d05d0ed4bcc049eaaed3a71db7c1badd9de1e42c3929398ee37b332` |
| dfir | `5257dcf4f389abe52441644eb503c561ad8505066f6720d5abdafbb3ac35887a` | `c0a2dd4ec2ba9b8c7135e39c1342793845807ac3e66f1c77a62da3eb40f9dff5` |
| ecs | `6467d607693538c762c7344e55858c33eb79897af7bc040f3c96031cd30d54d4` | `0bd1afd4c640070c046f0881b3c1d264651fdd282c73036462d0f6b42dd72b9d` |
| email | `ba12a47c0d891f6a76b1498d3f6b0d4eb9917822bac9c1b78ecd2f64370738c8` | `bece3ee443925cd74a4fd2a1f6d3868dd8e926c37693f6a7a2227e3f899760f5` |
| entra | `87920a46297bd0a21a1920409b9bcde999bea56be1bcb01b0589418618622239` | `cd6048f472360a1b43a378660f68a317c80e85a1a4835cfdcf31f3ae358d79a4` |
| evtx | `ebfb06ac5bf82fcd215d926e3dfee90db05c4f3f54170b5a1adab549ab119af2` | `48a52cf2db9d868cd6850b755aa3e0b5e9722580f5a8b82cd19d599e1bb219af` |
| fdr | `bde93959f21c3ae37d3e7c984e1f915d84a6b5ffe308ec521e75552cf929ed96` | `c563bdd761edb3ba0f943a5cc5c208407c24c6e43d53e0feee71f1d3b769b15a` |
| gcp-audit | `10fbae5fa83760dccefbd1941a85501dc06df2941e942989bcea899b28038798` | `fa0067d62e56f44faf89a9ba65c2587e84173d0537729a8dd70d4b27363461c8` |
| google-workspace | `8e69a4e24cc9bbb6466b36646a8cde0a15d5ced675adc5042ea9f005fc47d183` | `fc6efd0e8fc6fff2581df390c2a5873e33b7fff1581dc53bc58f903cad4477fc` |
| guardduty | `bfcefcd884b94ffa854d6bb677bdd1d0f6d370749bc9f213c892658fdd1b7708` | `e84a3b87e47aff985a2dfb2dc246670c3dba48c44a3a1334978eb93bd65d8daf` |
| identity | `da7b68d2f3fe77e2bf1c56e06b4b31244e67e614045fd44cb3b9f7a611baf1ce` | `c956364699c34133801e56e2d2752931213b0246e6048c3da32644452289d8db` |
| journald-compat | `2b6f897773f781c78d78837da1f89982d707777a6842760da9b81e1e195685ef` | `852a15f9ed4ba8aba85b89af5ed9e5f78a49c14b1da6f343f0832f7e08d5be03` |
| json-compat | `05c8f7a89b524b1d035a85dfb6fb295b4257162982c85926faaeec42fb09a57e` | `5ddeea0f0ea48f81ae73f5766cfe4e8ee25d1ee0ae827a87d180304f89144a06` |
| linux | `5cda401462735888ab84e1c85fd2f318d88d6e6bef308b8d06b316033b367824` | `8102e2572fbe9040cb183f0fe882efaa4bdced5dd2f7e81046882c9eac9b47b4` |
| macos | `cd273e8bfd9b5e37aa677bd74085454cf2266c17329cba2f68bb606904167f5e` | `7bf1f718fd2f0c0f9687d31f8503b2e8d2844a6c84b3e8740c58f5f989cc0ad2` |
| network | `950f021d58b306eb17e9542fee0cb49335ba38078915de3f3121e3fb9e370fe8` | `fc5e3448b88333696387eaf34916085f9056888facc16d071c4c40501855e8e6` |
| ocsf | `0bb87ed6115bd20221c992c52f8ecc5fc265c1037673067c24ef873d58eae995` | `b5a6b26265bb946c3a4bcfe4e9230f4bfbd4fb97723fc897be8dc12f575875a7` |
| syslog | `34d735d05ef6bf497dd31e0cb423e65ee69d535e271bc37906d45adbaab99fcf` | `368e25b460342e550fcf875204fc3d87800c977c951b2e816885dad7b8e80851` |
| udm | `fcf11b0fdb0fe1280d219882c6e49107f35a51645bd4842c84c369b774f12246` | `952dc446ef49c3aedb8f9028121b29e26ac9b6727b3c057bd381a58867005d05` |
