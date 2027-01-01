# Changelog

All notable changes to MacNoise will be documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> Entries from this point on are generated automatically by
> [release-please](https://github.com/googleapis/release-please) from
> Conventional Commits PR titles - see CONTRIBUTING.md#versioning for the
> required format. You no longer need to hand-edit this file.

## [3.0.0](https://github.com/0xv1n/macnoise/compare/v2.0.0...v3.0.0) (2027-01-01)


### ⚠ BREAKING CHANGES

* **service:** make cron observation read-only ([#173](https://github.com/0xv1n/macnoise/issues/173))
* **cli:** require a new scenario report file ([#171](https://github.com/0xv1n/macnoise/issues/171))

### Bug Fixes

* **cli:** clean up after a broken stdout pipe ([#169](https://github.com/0xv1n/macnoise/issues/169)) ([2adafb3](https://github.com/0xv1n/macnoise/commit/2adafb318457d2950c927b7fbe8982e0ba1f8e38))
* **cli:** require a new scenario report file ([#171](https://github.com/0xv1n/macnoise/issues/171)) ([8e4bcc4](https://github.com/0xv1n/macnoise/commit/8e4bcc4b52c696777a933d3db96e0f3d257d81a5))
* **evasion:** keep empty history selections empty ([#172](https://github.com/0xv1n/macnoise/issues/172)) ([241aa90](https://github.com/0xv1n/macnoise/commit/241aa9065920c4a73af719222ee3ee9730a7f349))
* **runner:** preserve conflicted workspace files ([#174](https://github.com/0xv1n/macnoise/issues/174)) ([971f16a](https://github.com/0xv1n/macnoise/commit/971f16a95e0222a47d4fe24c56b9bad416b5778f))
* **runner:** resolve scenario paths as opened ([#170](https://github.com/0xv1n/macnoise/issues/170)) ([b7abc0a](https://github.com/0xv1n/macnoise/commit/b7abc0a776b537918be1df9bda60b7e7f8ba511e))
* **scenarios:** archive owned decoys only ([#175](https://github.com/0xv1n/macnoise/issues/175)) ([1471932](https://github.com/0xv1n/macnoise/commit/147193242b49870bb178cf7816c18da3efede7c9))
* **service:** make cron observation read-only ([#173](https://github.com/0xv1n/macnoise/issues/173)) ([a270bbf](https://github.com/0xv1n/macnoise/commit/a270bbf26c810065c87a5f77dbb6293de6b1cbdc))

## [2.0.0](https://github.com/0xv1n/macnoise/compare/v1.1.0...v2.0.0) (2026-12-23)


### ⚠ BREAKING CHANGES

* **cli:** retire run --all and validate selectors and output paths ([#155](https://github.com/0xv1n/macnoise/issues/155))

### Features

* **clipboard:** record read and write activity ([#139](https://github.com/0xv1n/macnoise/issues/139)) ([3709b9f](https://github.com/0xv1n/macnoise/commit/3709b9f09b6397a543e9020de80f3213e914cc17))
* **file:** add delete and rename telemetry ([#137](https://github.com/0xv1n/macnoise/issues/137)) ([e81f85c](https://github.com/0xv1n/macnoise/commit/e81f85c3d317ffaccb86d7bfa9e9a3bbc1d3e0b3))
* **file:** add file mode telemetry ([#138](https://github.com/0xv1n/macnoise/issues/138)) ([b92e51b](https://github.com/0xv1n/macnoise/commit/b92e51bad7167640ef859ab54791da02da1f1511))
* **file:** add ownership telemetry ([#144](https://github.com/0xv1n/macnoise/issues/144)) ([57c0212](https://github.com/0xv1n/macnoise/commit/57c0212d198ec383e5ff83e55757d451d7aecaa4))
* **network:** emit UDP datagram telemetry ([#134](https://github.com/0xv1n/macnoise/issues/134)) ([f29363c](https://github.com/0xv1n/macnoise/commit/f29363c89d4a5a17e92987f82d875b2975cb7124))
* **tcc:** add native camera and microphone telemetry ([#140](https://github.com/0xv1n/macnoise/issues/140)) ([f9371e2](https://github.com/0xv1n/macnoise/commit/f9371e25c4ef532f2e998ce64c3e0bd471df386f))


### Bug Fixes

* **audit:** align records with OCSF schema 1.10.0 ([#131](https://github.com/0xv1n/macnoise/issues/131)) ([817c091](https://github.com/0xv1n/macnoise/commit/817c091e0a90f89af64fce8a62952037ea4d00a7))
* **audit:** attribute ATT&CK per emitted event ([#136](https://github.com/0xv1n/macnoise/issues/136)) ([b5c0c6d](https://github.com/0xv1n/macnoise/commit/b5c0c6dc2e1e0e6eaed93384710211f3e0e436c8))
* **audit:** omit attacks from lifecycle records ([#150](https://github.com/0xv1n/macnoise/issues/150)) ([c4adc07](https://github.com/0xv1n/macnoise/commit/c4adc0745070cc6b8b44c8d736fa1521f0590c02))
* **cli:** retire run --all and validate selectors and output paths ([#155](https://github.com/0xv1n/macnoise/issues/155)) ([d86cc1a](https://github.com/0xv1n/macnoise/commit/d86cc1af6ea9a287385d29bcc4237162f60426c0))
* exercise AMOS executable permission change ([#148](https://github.com/0xv1n/macnoise/issues/148)) ([ac6854b](https://github.com/0xv1n/macnoise/commit/ac6854b0f4b55045d634602a641f69f030ac30fb))
* **file:** honor discovery limits and report unchanged attributes accurately ([#162](https://github.com/0xv1n/macnoise/issues/162)) ([3951aa3](https://github.com/0xv1n/macnoise/commit/3951aa39e50cf7034aac092d2564d64d562bb067))
* **file:** preserve intervening edits during append and rollback ([#157](https://github.com/0xv1n/macnoise/issues/157)) ([1bc5ec2](https://github.com/0xv1n/macnoise/commit/1bc5ec27437e48def0087be5158917e42021e24a))
* **file:** prevent generated name collisions and archive path aliases ([#163](https://github.com/0xv1n/macnoise/issues/163)) ([43924e5](https://github.com/0xv1n/macnoise/commit/43924e5f5c8ca509b110cd0323931e2942fc21b5))
* keep scenario previews artifact-free ([#133](https://github.com/0xv1n/macnoise/issues/133)) ([f272619](https://github.com/0xv1n/macnoise/commit/f272619e0b63528d357f7af124e58d388cd2716f))
* **network:** reject invalid content type headers before execution ([#160](https://github.com/0xv1n/macnoise/issues/160)) ([c6609ed](https://github.com/0xv1n/macnoise/commit/c6609ed536d186330d1306df10c980e7e72bd5fc))
* post the AMOS archive bytes ([#126](https://github.com/0xv1n/macnoise/issues/126)) ([d0f68be](https://github.com/0xv1n/macnoise/commit/d0f68be9a64dacda369eb5384a2628e6638d6b93))
* **process:** record actual child PIDs ([#130](https://github.com/0xv1n/macnoise/issues/130)) ([2e9742b](https://github.com/0xv1n/macnoise/commit/2e9742b26cd0e6a536b7524cfcb0590fa631940e))
* **process:** report injection launch failures ([#127](https://github.com/0xv1n/macnoise/issues/127)) ([8e451dd](https://github.com/0xv1n/macnoise/commit/8e451dd29ee1ea159198ffb0f8dedaa2d06ef03a))
* **process:** report tool launch failures ([#141](https://github.com/0xv1n/macnoise/issues/141)) ([7e4ea38](https://github.com/0xv1n/macnoise/commit/7e4ea3871c7fb291cfd5cf318632fbf0ece75164))
* report listener connection errors ([#129](https://github.com/0xv1n/macnoise/issues/129)) ([b61d4ce](https://github.com/0xv1n/macnoise/commit/b61d4ce70129d3bf0835bc79d486a0ffd5123966))
* return service install errors ([#125](https://github.com/0xv1n/macnoise/issues/125)) ([9b3f707](https://github.com/0xv1n/macnoise/commit/9b3f707aa879b2b1b5dc3451b9a068e3ee8196b2))
* **runner:** defer unresolved scenario bindings in previews ([#167](https://github.com/0xv1n/macnoise/issues/167)) ([8a6a58c](https://github.com/0xv1n/macnoise/commit/8a6a58ca73f04beb6ee458504d5787cfa6bda2b2))
* **runner:** redact sensitive values across managed outputs ([#168](https://github.com/0xv1n/macnoise/issues/168)) ([9f0f6ce](https://github.com/0xv1n/macnoise/commit/9f0f6cec89e879e7f2b4ce70bcdaf8db534db7bc))
* **runner:** report audit write failures after cleanup ([#165](https://github.com/0xv1n/macnoise/issues/165)) ([ac2b5ad](https://github.com/0xv1n/macnoise/commit/ac2b5adcd2d1284695879c82413417741f393977))
* **runner:** report scenario failures consistently and join errors once ([#166](https://github.com/0xv1n/macnoise/issues/166)) ([f40d1db](https://github.com/0xv1n/macnoise/commit/f40d1dbe45af0fa0ad005dabd4e041f6f25d25df))
* **service:** protect user state during cleanup ([#159](https://github.com/0xv1n/macnoise/issues/159)) ([722369c](https://github.com/0xv1n/macnoise/commit/722369cb48fd314a55ade15dad60d45707cf9fea))
* **tcc:** propagate tool failures and reject nonregular probe inputs ([#156](https://github.com/0xv1n/macnoise/issues/156)) ([1fe2ef4](https://github.com/0xv1n/macnoise/commit/1fe2ef4b1046c102288526b985771313e2603ec9))
* use self targets for scenario injection ([#128](https://github.com/0xv1n/macnoise/issues/128)) ([d81c710](https://github.com/0xv1n/macnoise/commit/d81c7101a9dacf960c862144d8055356c16cb963))
* validate run IDs before execution ([#124](https://github.com/0xv1n/macnoise/issues/124)) ([2f82b38](https://github.com/0xv1n/macnoise/commit/2f82b38242bac276917e61936715ef4bb2a9cd8c))
* verify disk image ownership and report temporary file cleanup failures ([#158](https://github.com/0xv1n/macnoise/issues/158)) ([0f59270](https://github.com/0xv1n/macnoise/commit/0f59270fe2ac12cd8f7a35c587720eb909f92570))


### Performance Improvements

* **clipboard:** discard pasteboard bytes as they are counted ([#164](https://github.com/0xv1n/macnoise/issues/164)) ([d78423d](https://github.com/0xv1n/macnoise/commit/d78423d110f7277bb950a85b562b406a9e831dc5))
* **output:** encode JSONL once per event ([#161](https://github.com/0xv1n/macnoise/issues/161)) ([0e4374b](https://github.com/0xv1n/macnoise/commit/0e4374b541dbb84c6057dff3fb1c75879bedbdb2))


### Code Refactoring

* compose file hiding from primitives ([#142](https://github.com/0xv1n/macnoise/issues/142)) ([4969c0e](https://github.com/0xv1n/macnoise/commit/4969c0ec20eb474527505ed8593acd22139d5187))
* **credential:** split keychain access into modules ([#143](https://github.com/0xv1n/macnoise/issues/143)) ([5dda37c](https://github.com/0xv1n/macnoise/commit/5dda37c85600a83b3203f4db9f9d591a4bd2122c))
* **evasion:** compose masquerade scenario from primitives ([#146](https://github.com/0xv1n/macnoise/issues/146)) ([599e2fc](https://github.com/0xv1n/macnoise/commit/599e2fcf0b97e10d8144499910f0b0eb71f2f277))
* **evasion:** split anti-forensics actions ([#145](https://github.com/0xv1n/macnoise/issues/145)) ([6da1ce8](https://github.com/0xv1n/macnoise/commit/6da1ce888a2e78c5019eb1426eedad4cc82ccdbc))
* **process:** split Gatekeeper quarantine actions ([#147](https://github.com/0xv1n/macnoise/issues/147)) ([4855e82](https://github.com/0xv1n/macnoise/commit/4855e82edc877b5b67f59aaf8ddcd9870c3632e2))

## [1.1.0](https://github.com/0xv1n/macnoise/compare/v1.0.1...v1.1.0) (2026-12-09)


### Features

* bundle starter scenarios with releases ([#121](https://github.com/0xv1n/macnoise/issues/121)) ([27f37ac](https://github.com/0xv1n/macnoise/commit/27f37acb193be24944fbf0f67c87357d07568e3d))
* publish JSON contracts ([#123](https://github.com/0xv1n/macnoise/issues/123)) ([83d768d](https://github.com/0xv1n/macnoise/commit/83d768d3d512f4a82f80257d20a67d06ea93b81e))


### Bug Fixes

* complete scenario setup reports ([#118](https://github.com/0xv1n/macnoise/issues/118)) ([9895451](https://github.com/0xv1n/macnoise/commit/9895451541b52562ea1aef47b6f7befba6cdc220))
* propagate metadata write errors ([#116](https://github.com/0xv1n/macnoise/issues/116)) ([61997a0](https://github.com/0xv1n/macnoise/commit/61997a0330db573ca95765bc7c43ccc75ab92584))
* reject missing config files ([#115](https://github.com/0xv1n/macnoise/issues/115)) ([4123c8e](https://github.com/0xv1n/macnoise/commit/4123c8e194f596b0ca40aa7b8e5bf96e9c7c0cc6))
* restrict audit log permissions ([#117](https://github.com/0xv1n/macnoise/issues/117)) ([c98a70c](https://github.com/0xv1n/macnoise/commit/c98a70c0ddfa7afe6e69138210690e0cb03c2b90))
* scan release binaries before publishing ([#113](https://github.com/0xv1n/macnoise/issues/113)) ([e9fb724](https://github.com/0xv1n/macnoise/commit/e9fb72483886e7e289ba5aabe203cc3e93af5d8e))

## [1.0.1](https://github.com/0xv1n/macnoise/compare/v1.0.0...v1.0.1) (2026-10-29)


### Bug Fixes

* avoid blocking on nonregular file inputs ([#108](https://github.com/0xv1n/macnoise/issues/108)) ([c75c54c](https://github.com/0xv1n/macnoise/commit/c75c54cbed3d92c0e291707f7eb81474537815fe))
* handle absent plist keys ([#90](https://github.com/0xv1n/macnoise/issues/90)) ([9283693](https://github.com/0xv1n/macnoise/commit/92836939c783f713fa4015b00f687497f876ce18))
* honor zero timeout configuration ([#99](https://github.com/0xv1n/macnoise/issues/99)) ([71b3d30](https://github.com/0xv1n/macnoise/commit/71b3d3079efa504ae643f620e3c822d23a39a4ba))
* manage proc signal process lifecycle ([#98](https://github.com/0xv1n/macnoise/issues/98)) ([5679c6a](https://github.com/0xv1n/macnoise/commit/5679c6a5683f58e6b48487bfbd6e7a0d0c772724))
* preserve batch errors on cancellation ([#95](https://github.com/0xv1n/macnoise/issues/95)) ([eb901f7](https://github.com/0xv1n/macnoise/commit/eb901f701d38d70b7e548af0d11ecd1cb9eedd7d))
* preserve scenario step errors on cancellation ([#103](https://github.com/0xv1n/macnoise/issues/103)) ([b349a9e](https://github.com/0xv1n/macnoise/commit/b349a9e39912ad091b05a41c07f68eb1348e9a01))
* redact sensitive scenario audit values ([#96](https://github.com/0xv1n/macnoise/issues/96)) ([261ff2e](https://github.com/0xv1n/macnoise/commit/261ff2e2408855d0993df9d82fef8839923018e2))
* reject incomplete DNS exfil queries ([#97](https://github.com/0xv1n/macnoise/issues/97)) ([dc3ebed](https://github.com/0xv1n/macnoise/commit/dc3ebedd5fff169d888d0fb84765dcffe8c76a9a))
* report output and audit close errors ([#111](https://github.com/0xv1n/macnoise/issues/111)) ([53375a8](https://github.com/0xv1n/macnoise/commit/53375a8e5259c49f72f8e55c1a5c7eac054fcc85))
* report the selected executable path ([#110](https://github.com/0xv1n/macnoise/issues/110)) ([5b7abd3](https://github.com/0xv1n/macnoise/commit/5b7abd3c4d7a7c77bcd70c1e3a8ef005ca6b92dd))
* resolve scenario include symlinks ([#92](https://github.com/0xv1n/macnoise/issues/92)) ([8bd24ab](https://github.com/0xv1n/macnoise/commit/8bd24abc11f60e5ad8899c01f2b56fecee329c3c))
* use bound listener address ([#94](https://github.com/0xv1n/macnoise/issues/94)) ([9e1734c](https://github.com/0xv1n/macnoise/commit/9e1734c0de6f2dee8e00b4c09f8e65ab9c03139b))
* validate configured output formats on load ([#112](https://github.com/0xv1n/macnoise/issues/112)) ([3d6c56e](https://github.com/0xv1n/macnoise/commit/3d6c56eb3d50ea659e0111138c759ffe715f4656))
* validate TLS targets before execution ([#104](https://github.com/0xv1n/macnoise/issues/104)) ([ecfcc34](https://github.com/0xv1n/macnoise/commit/ecfcc347c44caa06a62e26e16e0f1f236fdae584))


### Code Refactoring

* consolidate artifact ownership ([#91](https://github.com/0xv1n/macnoise/issues/91)) ([4cfffa7](https://github.com/0xv1n/macnoise/commit/4cfffa740499823f85a554ee411e3f53bc2b1538))
* prepare scenarios once ([#86](https://github.com/0xv1n/macnoise/issues/86)) ([293fc29](https://github.com/0xv1n/macnoise/commit/293fc29e272d59bbcf64c7c579fc7098d9921e63))
* protect owned artifacts ([#88](https://github.com/0xv1n/macnoise/issues/88)) ([f61fe77](https://github.com/0xv1n/macnoise/commit/f61fe77762374caa46341a50ab4a7e99d4ea12eb))
* reuse scenario module invocation ([#106](https://github.com/0xv1n/macnoise/issues/106)) ([c1e9d83](https://github.com/0xv1n/macnoise/commit/c1e9d834c1fa937c0320927edc1f7f7350f484ad))
* route CLI output through command writers ([#107](https://github.com/0xv1n/macnoise/issues/107)) ([2371f31](https://github.com/0xv1n/macnoise/commit/2371f319ebd7116b516a5f5c3a6616d003629d25))
* track evasion staging ownership ([#89](https://github.com/0xv1n/macnoise/issues/89)) ([1c3fdc0](https://github.com/0xv1n/macnoise/commit/1c3fdc071373166d1274c3931a658c58e4d853bd))

## [1.0.0](https://github.com/0xv1n/macnoise/compare/v0.6.0...v1.0.0) (2026-09-15)


### ⚠ BREAKING CHANGES

* v1 removes superseded modules and categories and adopts versioned scenario, telemetry, and report contracts.

### Bug Fixes

* bound connected reverse shell shutdown ([#71](https://github.com/0xv1n/macnoise/issues/71)) ([29e6779](https://github.com/0xv1n/macnoise/commit/29e677959c5efd50513fb2de928ddd8529e314e7))
* honor beacon cancellation and test real HTTP execution ([#61](https://github.com/0xv1n/macnoise/issues/61)) ([bf868af](https://github.com/0xv1n/macnoise/commit/bf868af36ed719472a95dcecdd8b329cacedcfc5))
* honor TLS cancellation and test real handshakes ([#64](https://github.com/0xv1n/macnoise/issues/64)) ([e5b9a8f](https://github.com/0xv1n/macnoise/commit/e5b9a8fa7f23bd779f01bb72d103076aa8f11f80))
* include refactors in release notes ([#74](https://github.com/0xv1n/macnoise/issues/74)) ([4dec511](https://github.com/0xv1n/macnoise/commit/4dec511ba64ade4777eae3777e50eec777e4bd55))
* report discovery cancellation and test real commands ([#65](https://github.com/0xv1n/macnoise/issues/65)) ([b7b94df](https://github.com/0xv1n/macnoise/commit/b7b94dfa3e71d777ecb0b543fb53b58e9c06ab0a))
* report DNS exfil cancellation and test real queries ([#63](https://github.com/0xv1n/macnoise/issues/63)) ([0442dad](https://github.com/0xv1n/macnoise/commit/0442dad39fb94fed4ef7f55efba4b6c7f7ee51c6))
* report osascript cancellation and test real execution ([#66](https://github.com/0xv1n/macnoise/issues/66)) ([3ca30fb](https://github.com/0xv1n/macnoise/commit/3ca30fbfb01a4f9d0da469d71ee49ab487feb737))


### Documentation

* prepare the 1.0 contributor release ([#84](https://github.com/0xv1n/macnoise/issues/84)) ([5972caf](https://github.com/0xv1n/macnoise/commit/5972caf748ab82daba2bc2483185054878858834))


### Code Refactoring

* add file operation primitives ([#79](https://github.com/0xv1n/macnoise/issues/79)) ([a0eff2a](https://github.com/0xv1n/macnoise/commit/a0eff2ad31153f5633c7681834c506c4bf5c7c71))
* add network primitives ([#80](https://github.com/0xv1n/macnoise/issues/80)) ([7ed9ae4](https://github.com/0xv1n/macnoise/commit/7ed9ae45147f909dacd67da6f5f0d74a0f82c26f))
* add process execution primitives ([#78](https://github.com/0xv1n/macnoise/issues/78)) ([78ca83e](https://github.com/0xv1n/macnoise/commit/78ca83ea3bcb3114c1fdfea46895d91f46678a9c))
* add service and preference primitives ([#81](https://github.com/0xv1n/macnoise/issues/81)) ([d353229](https://github.com/0xv1n/macnoise/commit/d35322942c13a6ab624908b74dd071efe92df7aa))
* add typed module inputs ([#73](https://github.com/0xv1n/macnoise/issues/73)) ([fd9ca1b](https://github.com/0xv1n/macnoise/commit/fd9ca1b7f8fc7871546753ab51905da64155a523))
* add typed scenario runtime ([#77](https://github.com/0xv1n/macnoise/issues/77)) ([05d210b](https://github.com/0xv1n/macnoise/commit/05d210b2565bbedd4b64313d85ee6ec5c69605b6))
* add typed telemetry events ([#75](https://github.com/0xv1n/macnoise/issues/75)) ([df3b7ca](https://github.com/0xv1n/macnoise/commit/df3b7ca2ae790d519f1db2607a123bec05c77514))
* add volume and privacy primitives ([#82](https://github.com/0xv1n/macnoise/issues/82)) ([7b445a9](https://github.com/0xv1n/macnoise/commit/7b445a95f32b98678e201222f8d332cedd0dd335))
* isolate module execution ([#72](https://github.com/0xv1n/macnoise/issues/72)) ([fb8e829](https://github.com/0xv1n/macnoise/commit/fb8e829619f0eebd435d4bf522a6fa22af2ba08d))
* migrate scenarios to primitives ([#83](https://github.com/0xv1n/macnoise/issues/83)) ([71690ab](https://github.com/0xv1n/macnoise/commit/71690ab84a9464c7413f52ea61ff2a81f647048e))

## [0.6.0](https://github.com/0xv1n/macnoise/compare/v0.5.0...v0.6.0) (2026-09-07)


### Features

* add emitted event types to module catalog ([#55](https://github.com/0xv1n/macnoise/issues/55)) ([b10085a](https://github.com/0xv1n/macnoise/commit/b10085a4451c7f1e8347e70b24093bfbec70538e))
* add evade_masquerade module for masquerading telemetry ([#59](https://github.com/0xv1n/macnoise/issues/59)) ([dac53fa](https://github.com/0xv1n/macnoise/commit/dac53fa268aadab8552eb354103a913de0b6c0c4))
* add file_encrypt module (T1486) ([#60](https://github.com/0xv1n/macnoise/issues/60)) ([8fed3c5](https://github.com/0xv1n/macnoise/commit/8fed3c552852772e5c931cc7ae8770ef532ffe5e))
* emit machine-readable module catalog via list --format jsonl ([#54](https://github.com/0xv1n/macnoise/issues/54)) ([4e43bbd](https://github.com/0xv1n/macnoise/commit/4e43bbd6af80fdffb660787c2247c45a8330f222))
* extend run ID stamping to all artifact-producing modules ([#53](https://github.com/0xv1n/macnoise/issues/53)) ([b69944e](https://github.com/0xv1n/macnoise/commit/b69944eb4477727a89b642639def381cf65a4973))
* fold run ID into module artifacts for host telemetry correlation ([#52](https://github.com/0xv1n/macnoise/issues/52)) ([ef76f21](https://github.com/0xv1n/macnoise/commit/ef76f21b4ee487e6eba4183d59eb029bef3ca033))
* lift run ID to runner and expose via module context ([#51](https://github.com/0xv1n/macnoise/issues/51)) ([ebcab38](https://github.com/0xv1n/macnoise/commit/ebcab389e86df90f1ea6d4dc7035e7826949bdad))


### Bug Fixes

* register evasion module and clean up plist parent directory ([#49](https://github.com/0xv1n/macnoise/issues/49)) ([26fa322](https://github.com/0xv1n/macnoise/commit/26fa322ce9ec80006d618c1343371aa2d1bbf885))

## [0.5.0](https://github.com/0xv1n/macnoise/compare/v0.4.0...v0.5.0) (2026-08-28)


### Features

* add clickfix scenario for malicious copy-paste delivery ([#42](https://github.com/0xv1n/macnoise/issues/42)) ([5c169cd](https://github.com/0xv1n/macnoise/commit/5c169cd24ec74bdee404235137673fdd92e3e53f))
* add evade_log_clear module for defense evasion telemetry ([#47](https://github.com/0xv1n/macnoise/issues/47)) ([40cbdaa](https://github.com/0xv1n/macnoise/commit/40cbdaabf3251ac0705761b22af48742763a09e2))
* add net_dns_exfil for DNS subdomain exfiltration telemetry ([#46](https://github.com/0xv1n/macnoise/issues/46)) ([ecd65a4](https://github.com/0xv1n/macnoise/commit/ecd65a476e0151d13a4782b318a48bb70e0db76f))
* add net_tls module for TLS handshake telemetry ([#48](https://github.com/0xv1n/macnoise/issues/48)) ([2a95e06](https://github.com/0xv1n/macnoise/commit/2a95e0665bceea533dd64d584be059c8743ca057))
* add security software discovery to proc_discovery ([#45](https://github.com/0xv1n/macnoise/issues/45)) ([cfd2cf9](https://github.com/0xv1n/macnoise/commit/cfd2cf90b72af9e29958e87218e846553ba62815))
* extend es_file to cover ES open, setmode, and rename events ([#44](https://github.com/0xv1n/macnoise/issues/44)) ([d989926](https://github.com/0xv1n/macnoise/commit/d9899267647a5a4467cdf5ba067320d07c18e327))

## [0.4.0](https://github.com/0xv1n/macnoise/compare/v0.3.0...v0.4.0) (2026-08-11)


### ⚠ BREAKING CHANGES

* correct xpc module scope, parser, and MITRE mapping ([#32](https://github.com/0xv1n/macnoise/issues/32))

### Features

* add --no-cleanup and clear a batch of CLI and telemetry paper cuts ([#34](https://github.com/0xv1n/macnoise/issues/34)) ([939d5c0](https://github.com/0xv1n/macnoise/commit/939d5c093c5ee0001cb85a6c3cd26955e627b8ba))
* add cred_files to probe non-browser credential files ([#38](https://github.com/0xv1n/macnoise/issues/38)) ([3d418e7](https://github.com/0xv1n/macnoise/commit/3d418e77b702cb34ba585b17aca52b3611f527e3))
* add es_mount to emulate .dmg delivery ([#36](https://github.com/0xv1n/macnoise/issues/36)) ([41af1f4](https://github.com/0xv1n/macnoise/commit/41af1f450d849cf5a13b00e661b2cecbac53ae41))
* add event outcome to distinguish a refused action from a broken tool ([#35](https://github.com/0xv1n/macnoise/issues/35)) ([9320a5a](https://github.com/0xv1n/macnoise/commit/9320a5ac57c38e0a39821eef44ea9120964b9ce4))
* add file_keychain_copy to stage wholesale keychain copies ([#40](https://github.com/0xv1n/macnoise/issues/40)) ([9220b95](https://github.com/0xv1n/macnoise/commit/9220b95cb537c6de5eb35816c616373a5994256c))
* add svc_login_item for Login Items / BTM persistence ([#37](https://github.com/0xv1n/macnoise/issues/37)) ([c8545b9](https://github.com/0xv1n/macnoise/commit/c8545b9ee7b3df8abd17843528031a5988c6e1ca))
* add tcc_accessibility and tcc_screen_recording probes ([#39](https://github.com/0xv1n/macnoise/issues/39)) ([c1aeb39](https://github.com/0xv1n/macnoise/commit/c1aeb39ebf91b45c7e97c31b272121e4b7bf7f01))


### Bug Fixes

* correct xpc module scope, parser, and MITRE mapping ([#32](https://github.com/0xv1n/macnoise/issues/32)) ([6620f54](https://github.com/0xv1n/macnoise/commit/6620f54a5dd881b1c3f0cb8da3dc411817bee059))
* derive dry-run command from the executed launchctl argv ([#31](https://github.com/0xv1n/macnoise/issues/31)) ([1dd2a36](https://github.com/0xv1n/macnoise/commit/1dd2a363e8f444e0d5ead51357e902c8eaa06f0f))
* distinguish absent resources from TCC denials in probe modules ([#28](https://github.com/0xv1n/macnoise/issues/28)) ([b5cf791](https://github.com/0xv1n/macnoise/commit/b5cf7916fcd993dd9123a9a47d6139099a363381))
* target an injectable binary in proc_inject and report the real dyld outcome ([#33](https://github.com/0xv1n/macnoise/issues/33)) ([14e5697](https://github.com/0xv1n/macnoise/commit/14e5697342c5c46cb0db0fc664c7307e50f9fcd2))
* use launchctl bootstrap/bootout instead of legacy load/unload ([#30](https://github.com/0xv1n/macnoise/issues/30)) ([45b02cf](https://github.com/0xv1n/macnoise/commit/45b02cfaa546d095d07da2662b7350cffe9b74bc))

## [0.3.0](https://github.com/0xv1n/macnoise/compare/v0.2.1...v0.3.0) (2026-08-06)


### Features

* read browser credential files instead of stat-only probing ([#27](https://github.com/0xv1n/macnoise/issues/27)) ([377e7e0](https://github.com/0xv1n/macnoise/commit/377e7e0ecf0e23e490591a0ceeddf90c30efcddf))


### Bug Fixes

* correct net_dns MITRE mapping and add real T1518 coverage to proc_discovery ([#20](https://github.com/0xv1n/macnoise/issues/20)) ([2f64293](https://github.com/0xv1n/macnoise/commit/2f642932da19924ba80951f35a60117d598801e0))
* populate required OCSF file/process/device fields on audit records ([#23](https://github.com/0xv1n/macnoise/issues/23)) ([a08672e](https://github.com/0xv1n/macnoise/commit/a08672ea55dbdc40ed858445b6563d70c7740f98))
* rewrite OCSF classify.go to match real event types and correct activity IDs ([#22](https://github.com/0xv1n/macnoise/issues/22)) ([5c6360d](https://github.com/0xv1n/macnoise/commit/5c6360d8e53180553ba03e15ac778dffa31f6bbe))
* wire context cancellation into net_listen and net_revshell dials ([#24](https://github.com/0xv1n/macnoise/issues/24)) ([e6ddf4d](https://github.com/0xv1n/macnoise/commit/e6ddf4de91f4d99708e352bc01529977a7af7ff4))

## [0.2.1](https://github.com/0xv1n/macnoise/compare/v0.2.0...v0.2.1) (2026-08-01)


### Bug Fixes

* give proc_gatekeeper's 4 events distinct labels ([#15](https://github.com/0xv1n/macnoise/issues/15)) ([83944e5](https://github.com/0xv1n/macnoise/commit/83944e5e71ad5abc76daa48f47ebe940030a3d33))
* redact hidden-answer osascript output and cap AMOS dialog timeout ([#13](https://github.com/0xv1n/macnoise/issues/13)) ([e1be04b](https://github.com/0xv1n/macnoise/commit/e1be04ba762557413990864ab07ac516abd2a6c4))
* restore prior state correctly in file_modify and plist_modify cleanup ([#11](https://github.com/0xv1n/macnoise/issues/11)) ([d53203c](https://github.com/0xv1n/macnoise/commit/d53203c581a3bc04eac04466f8adf70f821e1b69))
* thread es_process's chain_depth through argv instead of nested string quoting ([#16](https://github.com/0xv1n/macnoise/issues/16)) ([2335090](https://github.com/0xv1n/macnoise/commit/23350904055af92f8a0e921ba6872081e9e5bcaf))

## [0.2.0](https://github.com/0xv1n/macnoise/compare/v0.1.0...v0.2.0) (2026-07-31)


### Features

* automate releases with release-please and Conventional Commits ([#7](https://github.com/0xv1n/macnoise/issues/7)) ([87a00c4](https://github.com/0xv1n/macnoise/commit/87a00c4fc7d7c6728394e2c2b0dc1c4688eb5925))


### Bug Fixes

* correct release-please tag component config for existing repo ([#8](https://github.com/0xv1n/macnoise/issues/8)) ([7b813f7](https://github.com/0xv1n/macnoise/commit/7b813f79fafb48a6a4930dddd6c5b07a84c601df))
* don't overwrite crontab when listing it fails ([#6](https://github.com/0xv1n/macnoise/issues/6)) ([7f1335f](https://github.com/0xv1n/macnoise/commit/7f1335f6b1c75e75e5cf033b14061ef8e0019887))

## [Unreleased]

### Fixed

- Module `Cleanup()` now runs when a run is interrupted, so Ctrl-C no longer
  leaves persistence artifacts on the host.
- An interrupted scenario stops at the step it reached and still writes its
  audit record.
- `svc_cron` no longer overwrites the user's crontab when `crontab -l` fails
  for a reason other than "no crontab exists" (e.g. access denied); it now
  aborts instead. `Cleanup()` also reports an error instead of silently
  succeeding when it can't verify the installed entry was removed.

### Changed

- `make test` and `make coverage` now include `./cmd/...` and `./modules/...`.

---

## [0.1.0] - 2026-02-21

### Added

- **19 telemetry modules** across 8 categories:
  - `network`: `net_connect`, `net_listen`, `net_beacon`, `net_revshell`, `net_dns`
  - `process`: `proc_spawn`, `proc_signal`, `proc_inject`
  - `file`: `file_create`, `file_modify`
  - `tcc`: `tcc_fda`, `tcc_contacts`
  - `endpoint_security`: `es_file`, `es_process`
  - `service`: `svc_launch_agent`, `svc_launch_daemon`
  - `plist`: `plist_create`, `plist_modify`
  - `xpc`: `xpc_connect`
- Cobra CLI with `run`, `list`, `info`, `scenario`, `categories`, and `version` commands
- JSONL and human-readable output formats via `internal/output`
- Scenario runner — chain modules into ordered sequences via YAML
- Pre-built scenarios: `network_only`, `edr_validation`, `full_sweep`, `lazarus_group`,  `amos_atomic_stealer`
- OCSF 1.7.0-aligned audit log via `--audit-log <path>` (`internal/audit`)
- `--dry-run` flag across all modules and scenarios
- Cross-compiled release binaries for `darwin/amd64` and `darwin/arm64`
- CI pipeline (lint, unit tests, macOS integration tests, multi-arch build)

[Unreleased]: https://github.com/0xv1n/macnoise/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/0xv1n/macnoise/releases/tag/v0.1.0
