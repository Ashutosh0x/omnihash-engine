# Third-Party Notices and License Attributions

`omnihash-engine` itself is licensed under the MIT License (`Cargo.toml`).

This repository embeds unmodified upstream consensus reference sources for **RandomX** under `third_party/randomx/` to guarantee bit-exact Monero (XMR) proof-of-work verification without diverging from consensus specifications.

---

## 1. RandomX (`third_party/randomx/`)

- **Upstream Repository:** https://github.com/tevador/RandomX
- **Pinned Commit:** `6fe0e390acc28a50bfe7f59603c2a6effae4a7cd`
- **License:** BSD-3-Clause (see [`third_party/randomx/LICENSE`](third_party/randomx/LICENSE))

```text
Copyright (c) 2018-2019, tevador <tevador@gmail.com>

Copyright (c) 2014-2019, The Monero Project

All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:
	* Redistributions of source code must retain the above copyright
	  notice, this list of conditions and the following disclaimer.
	* Redistributions in binary form must reproduce the above copyright
	  notice, this list of conditions and the following disclaimer in the
	  documentation and/or other materials provided with the distribution.
	* Neither the name of the copyright holder nor the
	  names of its contributors may be used to endorse or promote products
	  derived from this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### Bundled Subcomponents Inside `third_party/randomx/`

1. **BLAKE2 (`third_party/randomx/src/blake2/`):**
   - Original BLAKE2 reference source code by Samuel Neves / BLAKE2 team, distributed in upstream RandomX under **CC0 1.0 Universal (Public Domain Dedication)**.
2. **MSVC Assembly Macro Converter (`third_party/randomx/vcxproj/h2inc.ps1`):**
   - MIT-licensed helper script by `.NET Foundation and Contributors` used on MSVC builds to regenerate `src/asm/configuration.asm`.

---

## 2. Original OmniHash Integration Modules (MIT License)

All wrapper code, FFI boundaries, thread schedulers, huge-page/NUMA probes, thermal/RAM guardrails, Stratum V1/CryptoNote JSON-RPC pool client, read-only Monero wallet RPC integration, and test suites outside `third_party/randomx/` are original `omnihash-engine` code under the MIT License:
- `include/randomx_engine.hpp`
- `src/randomx_engine.cpp`
- `src/randomx/` (`mod.rs`, `config.rs`, `engine.rs`, `scheduler.rs`, `telemetry.rs`, `miner.rs`, `pool.rs`)
- Extensions in `src/wallet.rs`, `src/main.rs`, `CMakeLists.txt`, and `build.rs`
