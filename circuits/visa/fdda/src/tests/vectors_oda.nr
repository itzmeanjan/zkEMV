use crate::Card;
use emv::{BinMembership, Certificates, Challenge, decode_hex, TrustAnchors};

pub global ICC_MODULUS: [u8; 128] = decode_hex(
    "aa220ab87bb75a8c0c4faf60d2e765c94d44f7b5ca2d7d0132050bd47b1e9978fa7abcd40d02a5cfe9bff8b2196d0d889fe5ae67184903459d8eff6e59fe9e955eec0c2e78794b9ae58cfebc712367d8274cf281208cd6e0bce7a2300ee3782607bcf7113b2638dae96fbe6929e2c02442c901ccc72b90ea9923b950dc6771b9",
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
    bin_root: 0xc38f6665581babdc1150d560815d0f5b173286e507b983c0dc108ee72b5b6b8,
};

pub global CHALLENGE: Challenge =
    Challenge { nonce: decode_hex("3b1af372"), today_yymm: 0xa31, scope: 0x5c09e, disclosure: 0xf };

pub global CARD: Card = Card {
    certificates: Certificates {
        issuer_pubkey_cert: decode_hex(
            "ad2ba5969d12d86ab10b3b04d60a87ced0ef83d2a11faea244ab7d552b2e4acfc1b12e5a8995616700c7adbcabd376c8ed89fc92f26ebe7e9df3c1d66b7b19caba0a3a34eb70a525ab737e11fdc074f53824ce213ce36bf556ff3cc73937d2289122b64dc4603e734a781ab4a5c5c69330b2d6c246ae2a7c57eeb4dee43c61dac117140202b796c2c746872680ace007c06c728ee7bee53906db27cd77fb82d12009bde790e7b3b6750135973e18a7530ed536d87588fd4f98885fb01a7afe14bb9e48b5f5c44e4b76a564f859ff4fa366fe991bcda924a4ec72898d8cd7ec9188a53d97c2748a3e46129c9680c7e6cbd12a0a88b9215933",
        ),
        issuer_pubkey_remainder: decode_hex(
            "000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        issuer_pubkey_exponent: 0x3,
        icc_pubkey_cert: decode_hex(
            "0d43afbbfceef9b7195a751e3c180795ccb54e0c6d59a50fd73f167f44140313633093a81e1a1e01a2ca0d5c2234e75c1a40e5f64f64c6efc59c7f2ddfd389d81877fa22e54b046de4460ef35838c2c3d4b9fc6c135d27b579b814be961f19ef6d5724d8430a28b1e2bdb163770d9c079323c7f451cda330fb61d9664ab74752d73e9617915604c387e02a2b63d068a9631e71d51774301d2b818672b93efd29a9e65e650c08e56460c86860bc7e5973",
        ),
        icc_pubkey_remainder: decode_hex(
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        ),
        icc_pubkey_exponent: 0x3,
        static_data_to_authenticate: BoundedVec::from_array(decode_hex::<_, 22>(
            "5f24034912315a0899999200000000039f4a01822000",
        )),
    },
    signed_dynamic_app_data: decode_hex(
        "33f991c7c6a3d05fc4f749cfcf60ecb7dac3b5a8ba25245d449fa5a3555b58826f5359cab89031846296ce3366cfa49ba252442937de17f7e79cf73e9e8014e5ed6eccfc611380f78821035d33cdfea5d86dd83c22456074440ae2d144af4a814c57f1f0c4ac283f718788033a690ae4cc7503f5b0f0b5a9df1c864ebc92dc6b",
    ),
    card_auth_related_data: BoundedVec::from_array(decode_hex::<_, 7>("0176c640c40000")),
};

pub global BIN_MEMBERSHIP: BinMembership = BinMembership {
    low: 0xe8d42afe00,
    high: 0xe8d43a403f,
    country: 0x3e5,
    card_type: 0x2,
    brand: 0x2,
    commercial: false,
    slot: 0x2,
    siblings: [
        0x2017e4e8d449827fe8d43a4040,
        0x101cdaa56d2feb632367a38d8343a3d6011b89d45bd166b1376ee9da5359f8d1,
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

pub global SHORTEST_CARD_AUTH_RELATED_DATA: [u8; 5] = decode_hex("0176c640c4");

pub global SHORTEST_SIGNED_DYNAMIC_APP_DATA: [u8; 128] = decode_hex(
    "9ced377291f37211c2994e47b23efd07af96ff6076e4b83e3c955e83dc30380edd1b22201ee34294e7aa19e4fed4dcb33775dc9a3704a4fec469490ff60bca24c31753753e021e018ce386b4e4039f9f8999bce54a11eaa77d6791a63a0c8d6a756debfe9fdb4b0a5d549694d3166cf6144f3ef8e432517158bd886ecc2eba7e",
);

pub global LONGEST_CARD_AUTH_RELATED_DATA: [u8; 16] =
    decode_hex("0176c640c40000bbbbbbbbbbbbbbbbbb");

pub global LONGEST_SIGNED_DYNAMIC_APP_DATA: [u8; 128] = decode_hex(
    "46f688226c069119b77c7647004ad7c20bb6ebde1fe657f6870803bc9eeea8b56945f2fc4e1c2aa258411217542415eed1045d7d3c0c192e9a897bee7ca7c1d2cb4470953cece9693ea84b745fce5f3bc45b14e90624a86d276ed5dc0ee0eba2e0c45a78b7da33f1a12575325f5aa27d0aee01a7faadf885355736f3b29dbbc4",
);
