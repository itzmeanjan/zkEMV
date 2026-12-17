use crate::Card;
use emv::{BinMembership, Certificates, Challenge, decode_hex, TrustAnchors};

pub global ICC_MODULUS: [u8; 128] = decode_hex(
    "cd0d5bffff6316493c40650af4cd792139c007a4f095098e9dc36c032b4ca75ec154a6d31b181f9170ca6dede62125d6bd9b041a44a0767bfaa6b71b7dd4a8fafa19c35960bd2be1cb2b408506509a4470975428d6c861b96e7cff8e01039bda9730ccbc5e44605ee3bdef2c99d387fd90dacbb391ce351bcbe4de0056b51025",
);

pub global TRUST_ANCHORS: TrustAnchors = TrustAnchors {
    ca_modulus: [
        0x3431fd8ba64f4c8de26847c76c75d7,
        0xa3fe42ba490cc2898ddb89e3b8a1a0,
        0x36f1403773762684770b9d0d8f69d2,
        0xb35ce9759d21e48a7c9b3be97ad426,
        0xaced2ef9d2c2b9b3bc35868ee7c31a,
        0x7f6eb7e9d48e3b62a8b878649d8689,
        0x948f018bee9f8bff1d7f5378457bb4,
        0x6655014c004349a3640882d6073e19,
        0xf862b3bc05f5070f66c3a10045d192,
        0x152d6cecffb19a6bd3dec9f8473aad,
        0xae269f8fb7c363f7c265a2dbb70bf3,
        0xe89644e5837fc723a4f49bcdf08a13,
        0x22aae9d5440ee72cf16ce6d621a2a5,
        0x7859140ebab73a920e42a9f4187a7d,
        0x27a99467bbb3ea55d27e56439a63bb,
        0xba6828d4394fbf482f438c43cdac23,
        0xce62deaea97e0e01,
    ],
    bin_root: 0x11c1477cc885ff6570fb6bcf2387db47fa5031a31dbd303496b664779d06b8f6,
};

pub global CHALLENGE: Challenge =
    Challenge { nonce: decode_hex("a9be1d9c"), today_yymm: 0xa31, scope: 0x5c09e, disclosure: 0xf };

pub global CARD: Card = Card {
    certificates: Certificates {
        issuer_pubkey_cert: decode_hex(
            "ad91eb39215f705c95eb52bdc0e482eca79db4cb7a08071217c404e9e06854992e1689eb057f1e3c16bc8e06956fc5e686f7c8964bda391c84320a370514046830b5675d6941651f7ab96fa51eb82e51de79a8c743e657b8476a97b672b18466b123e6207a046cac567482fc718c8f3baf359c915ad8089c280468cf636fb3b50defbad5e64355d009ce508ffce5a8a419d80888fb3783a51a5cf05168622acba266d537d3be9c1b436cc8864336b58643fde22f2f08d7846c64a303e9b4ec1df61f244d52975342683e0727e6db0c033c86ba0642f2969afebe6b1d20a95d44536896d9ab684cdf9472bfcd09dec8b5dffd72f160c7f80c",
        ),
        issuer_pubkey_remainder: decode_hex(
            "000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        issuer_pubkey_exponent: 0x3,
        icc_pubkey_cert: decode_hex(
            "a5342f0491351e526b2be5e162c246fa03cb1d8adfbe881c620a471640a5bb02a653b4fd79d734af36ff99f67a65730fcdf6c5ea507c0347b7d402d930b050805ddd5055f1db6b784b069e01251b9a004cfa49352f2d33f8b5d31cc2151a91907901ae45114965dec0ee32ac415015226f028d7cff32d025d1d26b0e68444840fc9d4b39857c01d62813551b60723c1ba0785401d8429bfb0adb9b3fd85cb17d8f8041248dbc1178d500f53315294cb5",
        ),
        icc_pubkey_remainder: decode_hex(
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        icc_pubkey_exponent: 0x3,
        static_data_to_authenticate: BoundedVec::from_array(decode_hex::<_, 0>("")),
    },
    signed_dynamic_app_data: decode_hex(
        "c1225a90496845e68a4ffb4298e8458782f122aec565dce6ed40d3011783818dd45a9c5c73ed73a786a8eb1244f53b34322bea8aaf037f7e669cb7f373a8a6e03182a95685f4de4e1aa5e3be091714f4edd5f97076bd5b33f4ebc85eefb1ec27747e24b0846110f92b71fb24639028184b208d55aa23f1033506f54138b915ef",
    ),
    card_auth_related_data: BoundedVec::from_array(decode_hex::<_, 7>("013b1ba9a80000")),
};

pub global BIN_MEMBERSHIP: BinMembership = BinMembership {
    low: 0xe8d40c7980,
    high: 0xe8d41bbbbf,
    country: 0x3e7,
    card_type: 0x1,
    brand: 0x2,
    commercial: false,
    slot: 0x0,
    siblings: [
        0x301fe6e8d42afdffe8d41bbbc0,
        0xe64d415a0cf1c110818673b2d1f76d8772cfa94f8651552faeaddd5621bb564,
        0xe34ac2c09f45a503d2908bcb12f1cbae5fa4065759c88d501c097506a8b2290,
        0x21f9172d72fdcdafc312eee05cf5092980dda821da5b760a9fb8dbdf607c8a20,
        0x2373ea368857ec7af97e7b470d705848e2bf93ed7bef142a490f2119bcf82d8e,
        0x120157cfaaa49ce3da30f8b47879114977c24b266d58b0ac18b325d878aafddf,
        0x1c28fe1059ae0237b72334700697bdf465e03df03986fe05200cadeda66bd76,
        0x2d78ed82f93b61ba718b17c2dfe5b52375b4d37cbbed6f1fc98b47614b0cf21b,
        0x67243231eddf4222f3911defbba7705aff06ed45960b27f6f91319196ef97e1,
        0x1849b85f3c693693e732dfc4577217acc18295193bede09ce8b97ad910310972,
        0x2a775ea761d20435b31fa2c33ff07663e24542ffb9e7b293dfce3042eb104686,
        0xf320b0703439a8114f81593de99cd0b8f3b9bf854601abb5b2ea0e8a3dda4a7,
        0xd07f6e7a8a0e9199d6d92801fff867002ff5b4808962f9da2ba5ce1bdd26a73,
        0x1c4954081e324939350febc2b918a293ebcdaead01be95ec02fcbe8d2c1635d1,
        0x197f2171ef99c2d053ee1fb5ff5ab288d56b9b41b4716c9214a4d97facc4c4a,
        0x2b9cdd484c5ba1e4d6efcc3f18734b5ac4c4a0b9102e2aeb48521a661d3feee9,
        0x14f44d672eb357739e42463497f9fdac46623af863eea4d947ca00a497dcdeb3,
        0x71d7627ae3b2eabda8a810227bf04206370ac78dbf6c372380182dbd3711fe3,
        0x2fdc08d9fe075ac58cb8c00f98697861a13b3ab6f9d41a4e768f75e477475bf5,
        0x20165fe405652104dceaeeca92950aa5adc571b8cafe192878cba58ff1be49c5,
        0x1c8c3ca0b3a3d75850fcd4dc7bf1e3445cd0cfff3ca510630fd90b47e8a24755,
        0x1f0c1a8fb16b0d2ac9a146d7ae20d8d179695a92a79ed66fc45d9da4532459b3,
        0x38146ec5a2573e1c30d2fb32c66c8440f426fbd108082df41c7bebd1d521c30,
        0x17d3d12b17fe762de4b835b2180b012e808816a7f2ff69ecb9d65188235d8fd4,
    ],
};

pub global SHORTEST_CARD_AUTH_RELATED_DATA: [u8; 5] = decode_hex("013b1ba9a8");

pub global SHORTEST_SIGNED_DYNAMIC_APP_DATA: [u8; 128] = decode_hex(
    "055c57c5c683f8ed13ed7b28324577cf137587ac11a9861b9ac130c1bd94e349f5e306f688a59f6a3495a0db19ac1ddd61a121ef6917f5247fc2920f4411072d47ce543d827b25361293162b1c0d56c44a44b4d8f08cac9b695073dd3f60edbac455fab12162ff56fa4f1c32e90232640dcb364be2bd79808a92d41cf18a62d5",
);

pub global LONGEST_CARD_AUTH_RELATED_DATA: [u8; 16] =
    decode_hex("013b1ba9a80000bbbbbbbbbbbbbbbbbb");

pub global LONGEST_SIGNED_DYNAMIC_APP_DATA: [u8; 128] = decode_hex(
    "5fa3ce8e01983306ebefff5adc7027238f1cc822043b7b7ad13cfcd45c584afd37aa95fc50038b1cbf7eade4480ad8ac48ccbb279fe1ce67b57a9d92a1ab8397a789afdac4701f3b782b834c2fb0f25ee7233299fc3859eec0341be5715aca0b44db694829ea370b2847d9f2a1b347bcdd4e527d9c9304b64a2a81cc2b9069db",
);
