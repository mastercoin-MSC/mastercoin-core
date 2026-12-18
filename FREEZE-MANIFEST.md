# Core 32.1 port - consensus-surface freeze manifest

Status: **FROZEN** at the freeze head below. This file measures and records the frozen surface; it changes no frozen file.

| Field | Value |
|---|---|
| Project | Mastercoin (Omni Core layer on Bitcoin Core 32.1) |
| Freeze head commit | `f160441ede13da4829ba1e32953bdd7f50f83e65` |
| Base branch | `port/core-v32.1` (freeze head is its current head) |
| Recorded on branch | `muse/20261218-port-freeze-manifest` |
| Freeze date | 2026-12-18 |
| Frozen file count | 167 files under `src/omnicore/` (parser files and `rules.cpp` included, and named separately below) |
| Hash algorithm | SHA-256 over the raw file bytes (LF line endings, `core.autocrlf=false`; working-tree bytes equal the committed blob bytes at the freeze head) |

## Decisions of record (17 Dec 2026, port plan)

1. Freeze scope: `src/omnicore/` in full, the transaction parser, and the `rules.cpp` activation/parameter values.
2. Mechanical breaking rule: ANY change to a frozen file after the freeze automatically restarts the mainnet differential. This manifest is what makes that rule enforceable.
3. Guix is OUT of the freeze (build-system changes do not break it).
4. Evidence substitution stands: regtest soak, testnet parse, and the differential substitute for the per-stage exits.

## 1. The frozen set

### 1a. `src/omnicore/` in full - 167 files

Every tracked file under `src/omnicore/` at the freeze head, sorted by path:

| File | SHA-256 |
|---|---|
| `src/omnicore/activation.cpp` | `980cf2e878018f692a644efed8815c8e76194b272c39a1e6e10370b365277a68` |
| `src/omnicore/activation.h` | `8e5aabe42b1957848a6b28746b385971cdaa9723648d3ba86399ff18fdbef912` |
| `src/omnicore/CMakeLists.txt` | `a669ff1d6a1f3d2c98a5cf54c443529b8dab077f9d0dc0a34a70c2d41055f311` |
| `src/omnicore/coinscache.cpp` | `096faba1ec4a1ac342ea6984214599817ab20632d812e5d906429e8590065f1a` |
| `src/omnicore/coinscache.h` | `782f1191b97845def5db6215b171ccadc9773a78cfa07e0c4e3aa5f0e3fbccbe` |
| `src/omnicore/consensushash.cpp` | `d70db31d9753652fd085495a49dc2729dd0e1fa017d4c7e59ce9a8c993488783` |
| `src/omnicore/consensushash.h` | `ec55c7b6ff0b3077bc8679724fb1749607af58cc0c4ebbd7bbeff3ca2c9ce300` |
| `src/omnicore/convert.cpp` | `79df0142db3d87eb22c55dfb79ecf4026095a242d8a515410e3eddacb83c5b3c` |
| `src/omnicore/convert.h` | `6ec46dcf0b68532c17b0e0431ba35d7182d722de16aa3431599284fb2b575adf` |
| `src/omnicore/COPYING.md` | `23647af3fbe24dbb0043f80419ef7b6f4fcd2b3041046be8a2cacdebeb51e6b6` |
| `src/omnicore/createpayload.cpp` | `4dd4183d36a4fcd407ee346a12a890cfdd5e2de9dddd74686c052ddf8a6997ca` |
| `src/omnicore/createpayload.h` | `d4abb7ccc53481469b0eee6b577edd9aefc9cadedfd179cb43097cbc86f88d23` |
| `src/omnicore/createtx.cpp` | `77c11afa17ef6cd9ed0980eb35eb44f2e3c89a6a2b3875bfb08dde1bce8dff27` |
| `src/omnicore/createtx.h` | `c2a2667a2d22d352b623524846cf20fb538ef253be8bd79f2f7dc888d6d351d1` |
| `src/omnicore/dbaddress.cpp` | `f4f13803c07afcdfadf6b3dc1fe5fead178e09cb5275df75753af66cc163e7a0` |
| `src/omnicore/dbaddress.h` | `721a7299103778538e67218e956935aa7b94071c7821c9bfabe16da086479cff` |
| `src/omnicore/dbbase.cpp` | `dffec021cf845e575ee13dc9b36c894d1aa226bbde5a5abc2add4e9fc4ec62f2` |
| `src/omnicore/dbbase.h` | `268ebcf6e16fc505b35943c86f38323b5ae4d747d08d3c21f6fb8ea5c1d38773` |
| `src/omnicore/dbfees.cpp` | `4162bd6b292079d007c29de171860ea9ccf7ab849c77d3f58b503c6f096ff2f9` |
| `src/omnicore/dbfees.h` | `d8bf992503a53599a97b4c157c89124ddc8a6b2dad92e3d2fac0e23419672d1c` |
| `src/omnicore/dbspinfo.cpp` | `032c940ceb99380b3412e24c8870de711efa760975796dcd8c78ec561ca83bf5` |
| `src/omnicore/dbspinfo.h` | `af3f9bad1365f4324ed4363cc5539a2cfa13448869e166ff9206d98edcac84da` |
| `src/omnicore/dbstolist.cpp` | `3d6d676fc612737aa15a848cc5704fc2bef48324fd7e53b8992d7517904e00e2` |
| `src/omnicore/dbstolist.h` | `b5cc9ef27c608f290784f2cf3c1afee843190d3d84c465283e88d73326634e19` |
| `src/omnicore/dbtradelist.cpp` | `74bb7f67c1fda900d0d41428161671a1b0e8761a8bdc16ceaf313872506598a8` |
| `src/omnicore/dbtradelist.h` | `eb3447552ad2cfe897e1e46561ae3156ebbcabe50e8fa5613b1284cc5d72d544` |
| `src/omnicore/dbtransaction.cpp` | `83aede217040a69c0191e540152af21dca37432f46c71b50bd9bc4d8a87f6faa` |
| `src/omnicore/dbtransaction.h` | `3c7065654e8238df3b7fecfb7f00d5d26183041674b102e94e93ae3dd1bbda12` |
| `src/omnicore/dbtxlist.cpp` | `466afde34db4fc853a1a64a71c10e952619de1fe75fbb3990fa1395826185478` |
| `src/omnicore/dbtxlist.h` | `9f5dc84549c074cee18dc10890cafa557f5c3811ae675c0560422a5e3adff64e` |
| `src/omnicore/dex.cpp` | `96eb1c8f1774ec8fbad3a6efef0cf5b58f61cf7b622b8ad22ee22f1ce375f9b3` |
| `src/omnicore/dex.h` | `777501b3d99e40aea3a3c42a7497e4161db47f4525bf094a8146cf835bc7113a` |
| `src/omnicore/doc/configuration.md` | `923883d625ccdfe2f268901ce11ebcd4932578aa0c408bc9125e05264474d47a` |
| `src/omnicore/doc/release-notes.md` | `9a00d947bb798668b52fcd38bd3409b83ee250db7a877865a739cfb4555cf91d` |
| `src/omnicore/doc/release-notes/mastercore-0.0.9.1-release-notes.md` | `f9270c42424bedc9e9896cc5ab9bcbbdaa682e87c691f21603e750b8da635f5f` |
| `src/omnicore/doc/release-notes/mastercore-0.0.9.2-release-notes.md` | `04899a4b1931173463d7f8a8611802530bf2305b96c625591ada6b15fb2e0278` |
| `src/omnicore/doc/release-notes/mastercore-0.0.9-release-notes.md` | `0aace4ad2ba3aed24f387371706dff2e432a8325e8e8e2e6a34960ead33cf34d` |
| `src/omnicore/doc/release-notes/omnicore-0.0.10-release-notes.md` | `9f6c71dc10b1f11e9abe47fe59886d1fc93369bc061e9e12e8361df7a7d07079` |
| `src/omnicore/doc/release-notes/omnicore-0.0.11.0-release-notes.md` | `586786d0d30b0b1008a2c870a46fc8925990567647661b515b8b90857e672d44` |
| `src/omnicore/doc/release-notes/omnicore-0.0.11.1-release-notes.md` | `c4ae2ab169c1a47e45717fe80ffc535ec977b7bf13dc4c8e9b6f50d74b4f5a4d` |
| `src/omnicore/doc/release-notes/omnicore-0.0.11.2-release-notes.md` | `2050f5986afc59db826b751658db3a38cc8e1dfdad9ad55faec317847123b429` |
| `src/omnicore/doc/release-notes/omnicore-0.0.12-release-notes.md` | `068e6e0bb5d554e25d0a9ab4652f46ccc09560790f2ca42af11aa04686822b1d` |
| `src/omnicore/doc/release-notes/omnicore-0.10.0-release-notes.md` | `3becf404fdda7d281f9ddc621856e1b9c991e1cc999c7efee2b7a6f45eb34566` |
| `src/omnicore/doc/release-notes/omnicore-0.11.0-release-notes.md` | `920f692dd953ab50cf8d44ecc0ac092cca4f825dad427c22bc0d43ec7b97fe03` |
| `src/omnicore/doc/release-notes/omnicore-0.2.0-release-notes.md` | `8ae00690910aac90fafdc12d6fa68a87611990dd4d09de19dea7749702838f25` |
| `src/omnicore/doc/release-notes/omnicore-0.3.0-release-notes.md` | `3e3a0e7752fa37620de2d6c65eb384f03d20238322c44e19fdd4baf192a91e45` |
| `src/omnicore/doc/release-notes/omnicore-0.3.1-release-notes.md` | `614fef5b0de783e34205c79e71ec7bcaa796507bebfe6fd1d03b2bce82be547e` |
| `src/omnicore/doc/release-notes/omnicore-0.4.0-release-notes.md` | `15e0519ff143a5e02dd1f28af6dd4516a33a2e48b6faf02809d68781e949a531` |
| `src/omnicore/doc/release-notes/omnicore-0.5.0-release-notes.md` | `34da385a72d02a198c8aa959cff09675d7df91460deb579973fd162eb3048576` |
| `src/omnicore/doc/release-notes/omnicore-0.6.0-release-notes.md` | `515fc78d87eddd937f29718537ab8a59d5107a38c08c8a3cf39497a887b535d8` |
| `src/omnicore/doc/release-notes/omnicore-0.7.0-release-notes.md` | `8a072d23c8dfdc8de06bab0bcc06077637cd796e81ca5bb4f71f46ffb1e35380` |
| `src/omnicore/doc/release-notes/omnicore-0.7.1-release-notes.md` | `a02dd1ee337b411c5771836425bf2eb796b659644e3e67bb4beafd680d914ec1` |
| `src/omnicore/doc/release-notes/omnicore-0.8.0-release-notes.md` | `f83be5c17ecd9e22932baa0b1bc6d8957b63f636157fb1a2fd13ae5fa25916ac` |
| `src/omnicore/doc/release-notes/omnicore-0.8.1-release-notes.md` | `26fea8dcab720a9bd6e82b72d7d6d9da334a09ac83bcd03e2d8f9f4a4899041a` |
| `src/omnicore/doc/release-notes/omnicore-0.8.2-release-notes.md` | `6a68930866e297dd0a8903209ffdacb8fa9d113e18484fabe45fdf5a14062ecd` |
| `src/omnicore/doc/release-notes/omnicore-0.9.0-release-notes.md` | `72fb4ff8ad098d8b753ca22867662d1400809f167016c75dbcb640c55f9183d0` |
| `src/omnicore/doc/rpc-api.md` | `385f9d03b54c2325c76e1e4277cef263d4f09a7dd8c48b6f53408c8c567f6e7e` |
| `src/omnicore/doc/send-to-many.md.md` | `72a74b353fa0a3c5ac82af025026e55ee3db9dfb0b4063f7fa3ee102b904df5f` |
| `src/omnicore/encoding.cpp` | `30e26040621b1787d49498d94ac83ab6e2eec1c266a502c09fc1db3f9876eb2d` |
| `src/omnicore/encoding.h` | `02afa6dbc2e3f17b6213e84330d00f38941e9ac4decbb345bdcb2e71c8562e85` |
| `src/omnicore/errors.h` | `48be7ff59cdca8e0386130d255e170aa966550fe838021a4fd313d8242ed0b90` |
| `src/omnicore/log.cpp` | `788225133c9924c3f697a5f7fc084c220cbbda53812a00567e8d2e07c13975ac` |
| `src/omnicore/log.h` | `6f6bddc5068ab2fd47511128fa818f64181816a36c4de727c726c1efb917dfc9` |
| `src/omnicore/mdex.cpp` | `d045600688b033944531ee58190523b5bec2ed19291e7d6959d6e78b31b7c5af` |
| `src/omnicore/mdex.h` | `72a7d149582606da543a470fc529e7a314556a2cc2399f452ef7413bc71526f9` |
| `src/omnicore/mempool.cpp` | `7ea1a4e89fa4bd83aaa43d60a2779b6c70bc0ec12063cbbe6b42fbca1cfda89a` |
| `src/omnicore/mempool.h` | `48412bf567e1d70e71853f9d701f68b0104bdb486cae209d49fa70c036b5c628` |
| `src/omnicore/misc.cpp` | `c5ec89f267c18aa27a2c68a8c29a881f744b8e57d3059becff987642639a7a5a` |
| `src/omnicore/nftdb.cpp` | `87c51afbf8dd747e79ddf69d50615b281bf09fae53a37f0ac5e8598f36a7f950` |
| `src/omnicore/nftdb.h` | `b49c5e4ecf2bb2c4bcca06e52b19882d921ac8c01e7ac4b3d29d5750f6bb9351` |
| `src/omnicore/notifications.cpp` | `9042b234299fed98374a30c54498fddd745f0454374a6d8b610cec913c86744d` |
| `src/omnicore/notifications.h` | `2a7273e1f64eba225dc51784313eaab05fbdec3202e4c2ea11a890f4a4bc674d` |
| `src/omnicore/omnicore.cpp` | `fa118b4a59aceec86ca22a63c697ff78ba16225f5da97867500817012d81d5ea` |
| `src/omnicore/omnicore.h` | `6b914a63605f7aa0f1d5b5f38620c237faea7c37d4a901a2cfa3a6a4ac7ecbe7` |
| `src/omnicore/parse_string.cpp` | `02cafc15c7b467635228a060f31adc55abfd9c513e4b8b0872af677c7a4b9fba` |
| `src/omnicore/parse_string.h` | `047fe2fad6b33999515fcbe51b513aa04d48f331d3a1d8c5403496f2aeb0db23` |
| `src/omnicore/parsing.cpp` | `fa941a32bee11079dc51763b7333c22909a138e70ea65ae171369e217870ca0f` |
| `src/omnicore/parsing.h` | `a7c967348cc2681b13e7b989cde37d3afbdf732c27c3e957e5977631f54defc0` |
| `src/omnicore/pending.cpp` | `15bbe6d9c6948ebf20bf72655d5461a857e7e5754b8797687d7aee9200baf23f` |
| `src/omnicore/pending.h` | `973c5b72272b6cb9b597933df6f61cdde9ae20431ef7aaaae67306061433237b` |
| `src/omnicore/persistence.cpp` | `f0c744dacc305b0a3185bcf93074d3cb0fa85dee393b1f69c65dfbabbcc7c035` |
| `src/omnicore/persistence.h` | `0e963e8f21e0e70543340063c2e4004c8a5dffb8f821c19f103075bf73544cb1` |
| `src/omnicore/README.md` | `2c2033b8ba29a585f2f7ed7e7b00f22efc7baf492cced7be4e3a5017986573dc` |
| `src/omnicore/res/omnicore-cli-res.rc` | `7a010bb8c3efcc4681c0f5ab9b925d40de29af3333918dfe34b41cf76f196b2d` |
| `src/omnicore/res/omnicored-res.rc` | `c8dc5e0f68b237bfa44f863364be5c3e5cc811f1c3e24b44f9a6a7dbe23ec1e2` |
| `src/omnicore/res/omnicore-qt-res.rc` | `785d0c88b05eac3ee4eb7a03f2aad1a840b5c272d4096c23c9599b11918cfcd4` |
| `src/omnicore/res/omnicore-setup-win.nsi.in` | `913d1b4bf125492dfdde24cf16093f5965633ebcd03dac6749ee944ff9d5578d` |
| `src/omnicore/rpc.cpp` | `19d361060f7391bf644eba4941ca0556705fd4818b4f0ca59f613f549629a38d` |
| `src/omnicore/rpc.h` | `076e21be9232c3716cef99b6e5c60078c7ed0df50ffe8ecaa2bcb9d05e0ac7a4` |
| `src/omnicore/rpcmbstring.cpp` | `852934de727a41076f568ff92554c7795d0ab4ceb7857603b5e79fe7d7afbcb9` |
| `src/omnicore/rpcmbstring.h` | `54149cf7d0f7ccfa28554a4c351f976f6458a7c0e9d0b77d380e69c1f7254340` |
| `src/omnicore/rpcpayload.cpp` | `8f88eb7c3164be033bc447f0f4cdcb43a327a8e20970072af33a7a4e5556e7cf` |
| `src/omnicore/rpcrawtx.cpp` | `5a03d123a7166073639fa9d8b1b55b8e908a05af67fe3791a8701b449baad812` |
| `src/omnicore/rpcrequirements.cpp` | `6ef24a647fa626152b9a2bc8f3ff8c9cc9d6d7a42d3239e57087540a9ba36098` |
| `src/omnicore/rpcrequirements.h` | `d12f2e789de58fb0ef9e3fe11b39882dd0541e810f5e50237ff28ecd9945ba87` |
| `src/omnicore/rpctx.cpp` | `60ac9f37afb877fbfbc15a213d1c704b4b8035abd4024dffefd4aa3c34103ddd` |
| `src/omnicore/rpctxobject.cpp` | `678c6ed4bb24e799f00f88142bd9afaeca7a2ed4820c4c6c1041ebeb87f3b739` |
| `src/omnicore/rpctxobject.h` | `704721aa7614a21201ec8d882fc319631c33953e141f726fb09342cff6944b5c` |
| `src/omnicore/rpcvalues.cpp` | `70fbebc34a226cc4d3fe86d51ea6ffebb33df6be604c6cfdadedc271c85f30e7` |
| `src/omnicore/rpcvalues.h` | `6a32d45610355988b6a4e1e87f7bd75ca5006d75280dbe78480d274c2ea3b840` |
| `src/omnicore/rules.cpp` | `1ba325b4eb491cba482f75cc2418376dd47a2378e78a5d87f328365064330683` |
| `src/omnicore/rules.h` | `08c4b59a7c16e7d97f8378b645093bb94246a779be105c007b725379c0eb83ab` |
| `src/omnicore/script.cpp` | `7ca3b9752560b1c88c2288d63f8ed8559645ac5138d25da74debcc4773efc564` |
| `src/omnicore/script.h` | `7ea6525163392b672e3d544e327b2a3db278d2b52a34b4885a5270d85fece723` |
| `src/omnicore/seedblocks.cpp` | `2ebba858777653c85a18a7b99a4d099439b14be55e90c981c52611d172220845` |
| `src/omnicore/seedblocks.h` | `8f1f01474f1b475322af487ec9d5bb2f5f40a78e4b5cb6ecf31f86a2a02d5090` |
| `src/omnicore/sp.cpp` | `e47369179cfd2ec34c2b0ef8f417965b4e9ae18cd9adb597853a62a0fadfdaeb` |
| `src/omnicore/sp.h` | `282e9a80ac4256d70844dc1b34cdf0e054b2fcd0a4291230077d9f4156698ae4` |
| `src/omnicore/sto.cpp` | `280a9a9505a44922edcebb145fdb5c92833f522e967991e15cf756197a1fcd0b` |
| `src/omnicore/sto.h` | `8d1edb7afea305b5491a1a4b7f4aefa2ba9b64d3a98ba939307acab6380e0b6c` |
| `src/omnicore/tally.cpp` | `6b9eb2a8ba5960b4d42c659f656382211e11a7844f3d7a934f2ab0b66626905e` |
| `src/omnicore/tally.h` | `ea489af30c7a8d3fd5b9c491c2b4440efa56fc84910185cdf4446ae6f9bd9c63` |
| `src/omnicore/test/alert_tests.cpp` | `b8d7a875b84f792b8f392911669bfa54d9951c5e712ca043b854685caf3f6188` |
| `src/omnicore/test/change_issuer_tests.cpp` | `0a3781e6c78d80efd47e09de065b04e699532f141a2e823777ee7e001aeb7bb3` |
| `src/omnicore/test/checkpoint_tests.cpp` | `b8019e59ab3563d08b928bfb4dcb9a95872ccd0d3079007fe2423a0d92058403` |
| `src/omnicore/test/create_payload_tests.cpp` | `6c21270166b1260dfd119d4a8a3add19e899a7c668c0525a5763f4955614d932` |
| `src/omnicore/test/create_tx_tests.cpp` | `a5540bd1f9b85ffa7959af49f1da6dead76bb181ec5d7c1c24d118440ec03786` |
| `src/omnicore/test/crowdsale_participation_tests.cpp` | `4f5b72d2c56def3b9e2a97605d505bd53a15d968e80ebb337d6e7ebd03391f93` |
| `src/omnicore/test/dex_purchase_tests.cpp` | `1a52b2507c444f76376d6bb9a8578f01acfa1011cef5e654eb38c350951ec178` |
| `src/omnicore/test/encoding_b_tests.cpp` | `167e826bcba66135834e73ba4980e0855e2880f128adda7b991fa09a02488edb` |
| `src/omnicore/test/encoding_c_tests.cpp` | `0623812acfb1d35c44b9d1ef14a70ba8a6e6fce4c2559dc26f2a8965fb24448e` |
| `src/omnicore/test/exodus_tests.cpp` | `c80e67f72025ea0ddfdfe9b8a1a62d26f683dba1a36494fea2eb4706adcca2d9` |
| `src/omnicore/test/funded_send_tests.cpp` | `858313bbd01248766e997e99b1d37bdeb284e95b305c8705b6e8b00cf3455421` |
| `src/omnicore/test/iterator_tests.cpp` | `731d13aeed8b46539a734fda8b3e635798c3c539419edc34fb0ca8c874280f1e` |
| `src/omnicore/test/lock_tests.cpp` | `c9c70540070550e76492535bbbb8d36f30c24452d1f63c0509cdab1bd2613599` |
| `src/omnicore/test/marker_tests.cpp` | `21c48a77dad175debf7872e65811a12c2483c994e51487eabbd6a30a0b5d6e41` |
| `src/omnicore/test/mbstring_tests.cpp` | `9aaac48ce933dddb7b8ee460c39aff8bee59b24eab3e3432862117b2e03fe584` |
| `src/omnicore/test/nftdb_tests.cpp` | `cb6ad3d9a313aab8348886fcb84660cf6b113703d8affa6a13922a7f587b0074` |
| `src/omnicore/test/obfuscation_tests.cpp` | `e1b716ea46be4917acf369e5656adeb077068a1a9c41484e09e4c1895ff623ca` |
| `src/omnicore/test/output_restriction_tests.cpp` | `8718a6a82a64f2b5e750e4267d52d126f10cf481f77a14da958b635f4901921f` |
| `src/omnicore/test/params_tests.cpp` | `69605779da603e645e375c20f20591cf8b3c94f8d265c5edb18562321293859a` |
| `src/omnicore/test/parsing_a_tests.cpp` | `74ed6792499c32af6b411fa04df26b1cdf6a358681998b1ff8ad590285361bb1` |
| `src/omnicore/test/parsing_b_tests.cpp` | `274bd50e88903a68531d245b84e8ac9c47031187435e1c80dbd490954f99210e` |
| `src/omnicore/test/parsing_c_tests.cpp` | `54c3b41a55140bff4763290d607873c481cc5c1e021c933b70112d5117e008ec` |
| `src/omnicore/test/rounduint64_tests.cpp` | `86ba5683d4c0346621e60b1eeea35d43a5dfd4ffe7432698be2475a5ec1d1024` |
| `src/omnicore/test/rules_txs_tests.cpp` | `fe6cf5514e88f1d58776f15239a336806e03ee0d208590fa067a9c848e856e63` |
| `src/omnicore/test/script_dust_tests.cpp` | `c245d4fa046e24df3a218214ce0e186e26d61dfc16aabfd3379b29a6dc2054d2` |
| `src/omnicore/test/script_extraction_tests.cpp` | `ad89da6c7901784d33d26772993602a21a3b71e86f39e8542bbd5c5942764f25` |
| `src/omnicore/test/script_safeaddress_tests.cpp` | `c2e66c535a42dcc32224bb8e8a6e217d2e9bf2c30ecbe23193dad81f896c055c` |
| `src/omnicore/test/script_solver_tests.cpp` | `71120b308b05cbda1e74d27e90bedfad49293b4055e61da6872d1fae2b9b98a3` |
| `src/omnicore/test/sender_bycontribution_tests.cpp` | `b4b361d9098803c0200331ae35b60c4deeb5b0c70e50e407392ad778b40a223b` |
| `src/omnicore/test/sender_firstin_tests.cpp` | `c7d449975962a58b13832cd36ec790a5922990318e37993e08513e930629fe59` |
| `src/omnicore/test/strtoint64_tests.cpp` | `48203b66ccb7999152bbc55c09438dc460a3edd0fc296ab15ec113e84dc1a6e9` |
| `src/omnicore/test/swapbyteorder_tests.cpp` | `ca0b1281f3facd1dca98e8836a91d568edde4557b468686456a6576c5d67dbde` |
| `src/omnicore/test/tally_tests.cpp` | `b46f3ecc744849e81935c8e2dcd2b9d8a69b8db3d8f5483e59e72ab5f4771ccb` |
| `src/omnicore/test/test_fees.sh` | `91a72114877c1d062c8c6054c8b415a82a14ec91728e2d4343e0f79ab51718ac` |
| `src/omnicore/test/uint256_extensions_tests.cpp` | `5450818885858dbe679c6dff5cc91972ae93961ae1445fe5f9c1e8c620c5aff1` |
| `src/omnicore/test/utils_tx.cpp` | `cdb9bad8f4fc368b0e354b83a61d71d4cf428e1e10fa1b17c837319906470799` |
| `src/omnicore/test/utils_tx.h` | `ae9f9c6b5dbee3aa3f16d7b22e218d112dd2c4ec33bedc99c589cc375b58080c` |
| `src/omnicore/test/version_tests.cpp` | `16ce17f5f2a520eec8d0512f509ee1a9a03ea69bdaedcb15b3cab5aa1c0280fd` |
| `src/omnicore/tx.cpp` | `0e527cca4f21cfd4bf6ea3efe1e2c05109a8c8acfcdf09dd7dc4a230749b145b` |
| `src/omnicore/tx.h` | `12500fc0d7aad2d884f3d3bc70dedcad8babcf8448e2cd62be43fcbaa8fb1170` |
| `src/omnicore/uint256_extensions.h` | `6ef99f51d2c95a3ea902838f96061cbb4f5abd81648863488e8b987ee3036649` |
| `src/omnicore/utilsbitcoin.cpp` | `94248a86ddd5794cadf31eb2e83181877b26aa9d70ee433e21f15b935d15d317` |
| `src/omnicore/utilsbitcoin.h` | `dad83429d5ca445d1b25135ebd7bb8560670f13181e5f4d9efd1bdf98896b898` |
| `src/omnicore/utilsui.cpp` | `3d25baef972e291506b4a437d223e8c593253aaddbeac2b5ba83bda909fdcea3` |
| `src/omnicore/utilsui.h` | `a649c30472410a83b9946197072e82155aa1c20c29824b4d2324ca128be4d4eb` |
| `src/omnicore/validationinterface.cpp` | `7cd58e7ef997d3dec000c9e88ae5fdc2a3b7cad9bbaa6e9411a976c5eba28fd0` |
| `src/omnicore/validationinterface.h` | `808d17f4f668ef8f8085c522b94c132fceae0a86d2315d35a7538d16e19ec02f` |
| `src/omnicore/version.cpp` | `1d5a61167ba03e6b0ebbbf4a856f8f3c9f5439ab290e83cf931c23f31cb12d5e` |
| `src/omnicore/version.h` | `4d6d0b2c8ec02749feb620b2591dc654ccf0963efc171b6b67920b4d7968e613` |
| `src/omnicore/walletfetchtxs.cpp` | `eb714940a9af02e336e0ecf4027ad599fa7ec01541caeea2e6b59b256998bb03` |
| `src/omnicore/walletfetchtxs.h` | `9a529d923abd8e09df70c47bdc1c10dd53f3bbdf0987983067bed43fc7375de6` |
| `src/omnicore/wallettxbuilder.cpp` | `632068814cd739a6b7bd8abeed693f623a4be4072d7fd6e06cfaaea5064e0ba9` |
| `src/omnicore/wallettxbuilder.h` | `f77b3d997c2f76cb80588659c1fcf3c31ebcba64ff823f02126e60617edf7ea1` |
| `src/omnicore/walletutils.cpp` | `4fa3f444722cdb3dcafd38c886b2ff2188ae103e62f8683a4571569b52466e7e` |
| `src/omnicore/walletutils.h` | `be19101d3d6fa236ea162c7997a3f3761ec3ac1d1816bda39c9eead1b249069a` |

### 1b. The transaction parser - named explicitly

The parser files are part of the set in 1a; they are named here so the parser surface is enforceable on its own. The transaction parser is `CMPTransaction` (`interpret_Transaction` / `interpret_TransactionType`) plus the payload and encoding-class parsing it calls:

| File | SHA-256 |
|---|---|
| `src/omnicore/tx.cpp` | `0e527cca4f21cfd4bf6ea3efe1e2c05109a8c8acfcdf09dd7dc4a230749b145b` |
| `src/omnicore/tx.h` | `12500fc0d7aad2d884f3d3bc70dedcad8babcf8448e2cd62be43fcbaa8fb1170` |
| `src/omnicore/parsing.cpp` | `fa941a32bee11079dc51763b7333c22909a138e70ea65ae171369e217870ca0f` |
| `src/omnicore/parsing.h` | `a7c967348cc2681b13e7b989cde37d3afbdf732c27c3e957e5977631f54defc0` |

Related parsing helpers (`parse_string.cpp/.h`, `encoding.cpp/.h`, `script.cpp/.h`) are frozen via section 1a.

### 1c. `rules.cpp` activation/parameter values - named explicitly

| File | SHA-256 |
|---|---|
| `src/omnicore/rules.cpp` | `1ba325b4eb491cba482f75cc2418376dd47a2378e78a5d87f328365064330683` |

The whole file is frozen, so any change to its activation blocks, feature blocks, or other parameter values (for example the `MSC_*_BLOCK` / `*_FEATURE_BLOCK` values and the `INT_MAX` witness sentinels) breaks the freeze under the mechanical rule. The header `src/omnicore/rules.h` is frozen via section 1a.

## 2. Verification - re-checking the freeze in one command

From the repository root, on any later checkout, run:

    git diff --exit-code f160441ede13da4829ba1e32953bdd7f50f83e65 -- src/omnicore/

- Exit code 0 and no output: the frozen surface is untouched since the freeze head (this covers modified and deleted tracked files under `src/omnicore/`, which includes the parser files and `rules.cpp`; a newly added file there is caught by the hash check below and by `git status`).
- Non-zero exit code, or any diff output: a frozen file changed. Under the mechanical breaking rule, the mainnet differential restarts. No judgement call is involved.

To verify content hashes instead of git state (for example outside a git checkout), extract the table in section 1a and check it (POSIX / Git-Bash, from the repository root):

    sed -n 's/^| `\(src[^`]*\)` | `\([0-9a-f]*\)` |.*/\2  \1/p' FREEZE-MANIFEST.md | sha256sum -c -

Every line must report OK. Any FAILED line, or a missing file, breaks the freeze. On Windows PowerShell the equivalent check is to recompute `Get-FileHash -Algorithm SHA256` for each path in section 1a and compare with the recorded value.

## 3. Scope questions for the maintainer

The items below sit outside the three frozen categories as worded, but plausibly belong to the consensus surface. They are NOT included in the frozen set above and NOT silently excluded from consideration - each needs a maintainer decision. Until decided, the mechanical rule does not cover them.

- **Q1. `src/node/interface_ui.h` (Core-side Omni hook).** The port adds the `OmniStateChanged` / `OmniPendingChanged` / `OmniStateInvalidated` signals to this Bitcoin Core header - the only non-build Core source file the port touches. A change here does not alter parsing or activation, but it is part of the port hook surface. Freeze it, or leave it outside?
- **Q2. Build wiring that decides what actually compiles.** `src/CMakeLists.txt` (the `ENABLE_OMNI` gate and `add_subdirectory(omnicore)`) and `src/test/CMakeLists.txt` (the Omni unit-test list). Guix is explicitly out; CMake is not addressed by the decisions of record. (`src/omnicore/CMakeLists.txt` is already frozen as a file via 1a.) Should the CMake wiring that selects the frozen sources be frozen too?
- **Q3. Tests and docs inside `src/omnicore/`.** Section 1a freezes `src/omnicore/test/*`, `src/omnicore/doc/*`, the release notes, `README.md` and `COPYING.md` along with the consensus code, because the decision says `src/omnicore/` in full. A test-only or doc-only change would therefore restart the mainnet differential. Is that strictness intended, or should the mechanical rule apply only to non-test, non-doc files?
- **Q4. The Bitcoin Core 32.1 base itself.** The differential compares against this port, whose base is the Core 32.1 finalisation commit in the ancestry below the Stage 1 import. Rebasing `port/core-v32.1` onto a different Core commit changes the code the frozen layer runs on without touching any frozen file. Should the freeze head ancestry (in particular the Core base commit) be pinned as part of the freeze?
- **Q5. Functional tests under `test/functional/omni_*.py`.** These are differential/soak evidence rather than consensus code, and decision 4 makes that evidence load-bearing. They are outside `src/omnicore/` and unfrozen. Should the evidence tests be frozen so the evidence cannot drift after the freeze?

## 4. What the freeze does not cover

- Guix and the rest of the build system (decision 3), apart from open question Q2.
- Anything outside `src/omnicore/` other than the items raised in section 3.
- Runtime data (chainstate, Omni persistence databases, seed/checkpoint data produced at runtime); the freeze covers source content only.

## Method

Hashes were computed with SHA-256 over the raw bytes of each tracked file under `src/omnicore/` in a clean checkout of the freeze head (`git status` empty for that tree). Untracked files were not counted. This manifest is the only file this job adds; no frozen file was modified.
