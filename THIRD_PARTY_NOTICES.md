# Third-party notices

IRMind is licensed under `MIT OR Apache-2.0`. Dependencies retain their own licenses. `Cargo.lock` records their versions, and `deny.toml` lists permitted license expressions.

## Contributor Covenant 3.0

`CODE_OF_CONDUCT.md` and `CODE_OF_CONDUCT.es.md` are adapted from [Contributor Covenant 3.0](https://www.contributor-covenant.org/version/3/0/), stewarded by the Organization for Ethical Source. Copyright remains with its contributors. The text is licensed under [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/); our adaptations and Spanish translation retain that license. This notice does not change the license of IRMind's code.

## HuntEval public episode fixture

`crates/modules/parser-json/tests/fixtures/hunteval-aws-iam-001.json` is copied from
[`ns2switch/HuntEval`](https://github.com/ns2switch/HuntEval), commit
`4cbb555a56bc17cb03b988ad2f15b1374eecf183`, path
`datasets/aws/aws-iam-001/source/events.json`, SHA-256
`f3bb0e0b52d86b5760dd69163479d3eeb4e97b1e6e81ab922127aa8d2646831d`.
Copyright 2026 Aníbal Cañada. Licensed under Apache-2.0; see the upstream
[`LICENSE`](https://github.com/ns2switch/HuntEval/blob/4cbb555a56bc17cb03b988ad2f15b1374eecf183/LICENSE).
`crates/bin/src/demo/expected.json` contains only the event IDs, entity IDs,
and technique IDs needed for the offline demo check, derived from the same
episode's `private/ground-truth.json`. It is parsed only when `/demo check`
runs. The full ground-truth file is not included; the external evaluator
downloads and verifies it only when it runs.

## HuntEval Azure and GCP skill fixtures

The skill integration suite reuses two small synthetic source episodes and their
separately stored evaluator answers from the same Apache-2.0 HuntEval commit above.
Copyright 2026 Aníbal Cañada. The public episode fixtures are copied unchanged to
`crates/testkit/fixtures/skills-expanded/azure-entra-identity-compromise/source/hunteval.json`
and `crates/testkit/fixtures/skills-expanded/gcp-service-account-abuse/source/hunteval.json`.
Evaluator answers live only under `crates/testkit/fixtures/skills-expanded/private/`.
They are not packaged as skills, ingested as evidence or sent to the model.

| Upstream path | SHA-256 |
| --- | --- |
| `datasets/azure/azure-iam-001/source/events.json` | `6eae0dadfb042e9beeed048d5ee8e84daa727d0e0d204ccf46def638c2dea6ad` |
| `datasets/azure/azure-iam-001/private/ground-truth.json` | `316fa58dfbd4cc5555c8a9b9d03b5f260219e5efb67d8da38364aecb6cf335d3` |
| `datasets/gcp/gcp-iam-001/source/events.json` | `9f5dc4a91c5b7347062107c2021224e1fd48bde5145304f4e0e9558269333452` |
| `datasets/gcp/gcp-iam-001/private/ground-truth.json` | `9b7246483efb1734b54558b0aa8df4d52c58785c1167232c4937a6f1137ec81d` |

## `option-ext` 0.2.0

`option-ext` is licensed under [MPL-2.0](https://www.mozilla.org/en-US/MPL/2.0/). It is included in a larger work without changing the license of IRMind's own code. The source for the used version is available on [crates.io](https://crates.io/crates/option-ext/0.2.0) and in its [repository](https://github.com/soc/option-ext). Its files retain MPL-2.0 and are not relicensed under IRMind's license.

Before a formal external binary release, generate and review complete third-party notices for the exact published version, including the bundled SQLite component. `cargo-deny` checks permitted license expressions but does not replace that notices review.

## EVTX decoding helper

The separately resolved `irmind-evtx` executable uses the official `evtx` 0.15.1 crate (MIT OR Apache-2.0), maintained at https://github.com/omerbenamram/evtx. Its dependencies and native-code audit are distributed with the helper SBOM. The small EVTX fixtures in `crates/testkit/fixtures/parser-evtx` are generated from synthetic events by `scripts/generate_evtx_fixture.py`; they contain no collected incident data.

## winstructs GUID-only subset

The isolated EVTX helper uses a reviewed GUID-only subset of
[winstructs 0.3.2](https://github.com/omerbenamram/winstructs), by Omer Ben-Amram
and Matthew Seyer, under its MIT OR Apache-2.0 license. The retained parsing,
serialization and error files are unchanged; unused NTFS, security and timestamp
modules are omitted. The official EVTX decoder is unchanged. The verified source
archive and file hashes are recorded in
[the provenance manifest](helpers/evtx/vendor/winstructs/UPSTREAM.json), with
[the upstream license](helpers/evtx/vendor/winstructs/LICENSE).


## Reviewed Arrow and Parquet source patches

IRMind includes the published Apache `arrow-array` 59.3.2 and `parquet` 59.3.0
sources under `vendor/`, with calendar dependency substitutions. Both are
Apache-2.0, copyright The Apache Software Foundation. Their original
`LICENSE.txt` and `NOTICE.txt`, archive checksums, original file hashes and local
patch hashes accompany the sources. See each directory's `IRMIND_PATCH.md` and
`UPSTREAM.json`. The Arrow umbrella is replaced by the same versioned array,
schema, select and ordering components; no local Arrow cast patch is required.

## Email syntax library

The experimental email decoder uses [mail-parser 0.11.9](https://github.com/stalwartlabs/mail-parser)
from Stalwart Labs, with optional features disabled, and its compile-time
[hashify 0.2.9](https://github.com/stalwartlabs/hashify) dependency. Both declare
`Apache-2.0 OR MIT`; their source notices and licenses remain their own. IRMind
uses the headers-only parser and bounded transport decoding, with its own MIME
traversal and source limits. These dependencies do not supply network or execution
capabilities to evidence. Release SBOMs record the exact resolved packages.

## Sigma rule syntax

The local Sigma module uses saphyr-parser 0.3.4 with default features disabled.
Its dependency arraydeque 0.5.1 provides the parser's token queue. Both packages
are used under the MIT license, reproduced below.

### saphyr-parser 0.3.4 (Chen Yuheng)

```text
The MIT License (MIT)

Copyright (c) 2015 Chen Yuheng

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### saphyr-parser 0.3.4 (Ethiraric)

```text
The MIT License (MIT)

Copyright (c) 2023 Ethiraric

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### arraydeque 0.5.1 (Andy Lok)

```text
The MIT License (MIT)

Copyright (c) 2018 Andy Lok <andylokandy@hotmail.com>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## SigmaHQ ZIP reader

The bounded ZIP reader uses the maintained Rust zip crate with only its
flate2 deflate feature. The notices below cover its new dependency closure
entries, including the platform-specific nix entry in the lockfile.

### [zip 9.8.2](https://crates.io/crates/zip/9.8.2)

```text
The MIT License (MIT)

Copyright (c) 2014 Mathijs van de Nes

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### [typed-path 0.13.0](https://crates.io/crates/typed-path/0.13.0)

```text
Permission is hereby granted, free of charge, to any
person obtaining a copy of this software and associated
documentation files (the "Software"), to deal in the
Software without restriction, including without
limitation the rights to use, copy, modify, merge,
publish, distribute, sublicense, and/or sell copies of
the Software, and to permit persons to whom the Software
is furnished to do so, subject to the following
conditions:

The above copyright notice and this permission notice
shall be included in all copies or substantial portions
of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF
ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED
TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A
PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT
SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR
IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

### [constant_time_eq 0.6.2](https://crates.io/crates/constant_time_eq/0.6.2)

```text
Permission is hereby granted, free of charge, to any person obtaining a
copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```

### [nix 0.31.3 (Apple and BSD targets)](https://crates.io/crates/nix/0.31.3)

```text
The MIT License (MIT)

Copyright (c) 2015 Carl Lerche + nix-rust Authors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```


## Dalek signatures and key agreement

The release uses `curve25519-dalek` 5.1.0, `ed25519-dalek` 3.0.0 and
`x25519-dalek` 3.0.0 under BSD-3-Clause. The signed SBOMs record the resolved
supporting crates. These are the upstream notices for the exact releases.

### curve25519-dalek-5.1.0

```text
Copyright (c) 2016-2021 isis agora lovecruft. All rights reserved.
Copyright (c) 2016-2021 Henry de Valence. All rights reserved.
Copyright (c) 2025-2026 The Beneficial AI Foundation. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### ed25519-dalek-3.0.0

```text
Copyright (c) 2017-2019 isis agora lovecruft. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### x25519-dalek-3.0.0

```text
Copyright (c) 2017-2021 isis agora lovecruft. All rights reserved.
Copyright (c) 2019-2021 DebugSteven. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

1. Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS
IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED
TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Local WebAssembly hook interpreter

The Linux hook interpreter uses Wasmi 2.0.4, wasmi_collections 2.0.4,
wasmi_core 2.0.4 and wasmi_ir 2.0.4. The upstream source provides the
[MIT](https://github.com/wasmi-labs/wasmi/blob/54af418101da4183aef27a1c6b5b12d8a92338be/LICENSE-MIT)
and [Apache 2.0](https://github.com/wasmi-labs/wasmi/blob/54af418101da4183aef27a1c6b5b12d8a92338be/LICENSE-APACHE)
license texts.

It also uses wasmparser 0.228.0. The upstream source provides the
[MIT](https://github.com/bytecodealliance/wasm-tools/blob/e66235859a6ec0502bf6f9dcc358953eda4cafcc/LICENSE-MIT),
[Apache 2.0](https://github.com/bytecodealliance/wasm-tools/blob/e66235859a6ec0502bf6f9dcc358953eda4cafcc/LICENSE-APACHE)
and [Apache 2.0 with LLVM exception](https://github.com/bytecodealliance/wasm-tools/blob/e66235859a6ec0502bf6f9dcc358953eda4cafcc/LICENSE-Apache-2.0_WITH_LLVM-exception)
license texts.

spin 0.9.9 is distributed under the MIT license. Copyright (c) 2014 Mathijs
van de Nes.

## Windows field-location references and ECS schema check

`scripts/schema/ecs-9.5.0.json` extracts field names, types and allowed values
from [Elastic Common Schema v9.5.0](https://github.com/elastic/ecs/tree/v9.5.0),
copyright Elasticsearch B.V. and contributors, under Apache-2.0. The snapshot
records the URL and SHA-256 of the upstream file.

The development-only EVTX draft converter reads
[Eric Zimmerman's EvtxECmd maps](https://github.com/EricZimmerman/evtx/tree/d1364c1e59cc124d24643106cae7615476946372/evtx/Maps)
under the upstream [MIT license](https://github.com/EricZimmerman/evtx/blob/d1364c1e59cc124d24643106cae7615476946372/LICENSE).
Each draft retains its map URL and author, where present. The converter does
not embed the upstream rules or their example records.
