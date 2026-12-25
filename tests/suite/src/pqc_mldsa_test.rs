use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use dotrs::System::Convert;
use dotrs::System::Security::Cryptography::{
    CryptoErrorKind, MLDsa, MLDsaAlgorithm, PqcPreHashAlgorithm, Shake256,
};

fn hex_bytes(hex: &str) -> Vec<u8> {
    match Convert::from_hex(hex) {
        Ok(v) => v,
        Err(_) => Vec::new(),
    }
}

fn seq_bytes(start: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(start.wrapping_add(i as u8));
    }
    out
}

fn test_mldsa_sizes_and_dotnet_kat() {
    let size_ok = MLDsaAlgorithm::MLDsa44.name() == "ML-DSA-44"
        && MLDsaAlgorithm::MLDsa44.public_key_size_in_bytes() == 1312
        && MLDsaAlgorithm::MLDsa44.secret_key_size_in_bytes() == 2560
        && MLDsaAlgorithm::MLDsa44.signature_size_in_bytes() == 2420
        && MLDsaAlgorithm::MLDsa44.private_seed_size_in_bytes() == 32
        && MLDsaAlgorithm::MLDsa44.mu_size_in_bytes() == 64
        && MLDsaAlgorithm::MLDsa65.public_key_size_in_bytes() == 1952
        && MLDsaAlgorithm::MLDsa65.secret_key_size_in_bytes() == 4032
        && MLDsaAlgorithm::MLDsa65.signature_size_in_bytes() == 3309
        && MLDsaAlgorithm::MLDsa87.public_key_size_in_bytes() == 2592
        && MLDsaAlgorithm::MLDsa87.secret_key_size_in_bytes() == 4896
        && MLDsaAlgorithm::MLDsa87.signature_size_in_bytes() == 4627;
    crate::assert_true(size_ok, "MLDsaAlgorithm 全 3 セット名称・サイズ定数");

    // .NET 11.0.1 実測 KAT: ML-DSA-44, seed = [1..=32]
    let seed32 = seq_bytes(1, 32);
    let expected_pk_head =
        hex_bytes("510C9BFD1DD7374F4E8AE71DD58281106A93412ED8FA357F74BBB4661ECB1921");
    let expected_pk_tail = hex_bytes("0B4FD76F59CD29AC8975ADA5C7135CF6");
    let expected_sk_head = hex_bytes(
        "510C9BFD1DD7374F4E8AE71DD58281106A93412ED8FA357F74BBB4661ECB1921D3A75FC93B88EF0E6A9B851BECEC19999BE81068C859D6DF115C608C1501170EB6C055C22F6255924976D895A5F54D2C38596C403CCEF6F973E22A5F8C7C2BA83633447090A78B22BB41CFDEDAFBCB2EDECF9070CCE612E42AB0A1F13EB9DC3C",
    );
    let expected_p8_seed = hex_bytes(
        "3034020100300B0609608648016503040311042280200102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F20",
    );
    let expected_p8_exp_head =
        hex_bytes("30820A18020100300B060960864801650304031104820A0404820A00510C9BFD");
    let expected_spki_head = hex_bytes("30820532300B06096086480165030403110382052100510C9BFD1DD7");

    let Ok(dsa) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa44, &seed32) else {
        crate::assert_true(false, "MLDsa44 .NET 11 KAT import_private_seed");
        return;
    };
    let pk = dsa.export_public_key();
    let Ok(sk) = dsa.export_secret_key() else {
        crate::assert_true(false, "MLDsa44 export_secret_key");
        return;
    };
    let Ok(dsa_exp) = MLDsa::import_secret_key(MLDsaAlgorithm::MLDsa44, &sk) else {
        crate::assert_true(false, "MLDsa44 import_secret_key");
        return;
    };
    let Ok(p8_seed) = dsa.to_pkcs8_der() else {
        crate::assert_true(false, "MLDsa44 to_pkcs8_der(seed)");
        return;
    };
    let Ok(p8_exp) = dsa_exp.to_pkcs8_der() else {
        crate::assert_true(false, "MLDsa44 to_pkcs8_der(expanded)");
        return;
    };
    let spki = dsa.to_spki_der();

    let kat_ok = pk.get(..32) == Some(expected_pk_head.as_slice())
        && pk.get(pk.len().saturating_sub(16)..) == Some(expected_pk_tail.as_slice())
        && sk.get(..128) == Some(expected_sk_head.as_slice())
        && p8_seed.as_slice() == expected_p8_seed.as_slice()
        && p8_exp.len() == 2588
        && p8_exp.get(..32) == Some(expected_p8_exp_head.as_slice())
        && spki.len() == 1334
        && spki.get(..28) == Some(expected_spki_head.as_slice())
        && dsa_exp.export_private_seed().err().map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidPrivateKey);
    crate::assert_true(
        kat_ok,
        "MLDsa44 .NET 11 実機一致 KAT (pk / rho||K||tr / PKCS#8 seed・exp / SPKI)",
    );

    // .NET 11.0.1 実機 SignData / SignPreHash 出力署名のクロス検証
    let dn_msg = b"dotrs-dotnet11-cross";
    let dn_ctx = b"ctx11";
    let dn_sig_pure = hex_bytes(
        "07620B097AD896398EFCB4A4526E3D96EF930BBF448025D3A262635461F6523F1F63F4516C3211B1B10524F2E97010397C55155BF75564F4B740AFCCD59179F43591FA594DB61B1C0094B307810B6B61CE31BC1BE0005F9BD0891F2FE067FD111F141F49718C25EC810416D1963BDA7DB061D2F6606FCC7C10B2B45023F206018C27E941840CC0E6FAFBEB54F7CCF1E8343354B34958066F7BF7D1D8BB26ABD99AC3E4CCE777930850B4D964D6E166E5684732DE7E044A9F1E4D7D6C0B9B648215C586EE5F8881F414E3B720A57C836DECB0B786F5CD20C20EFED47B34E2C21A05667ADD4285121E1B493E3C50F294EF5B8D198A0AE23288AEB0EE24A6D85651E487807E9E0CD8B5AE006D1244FA55D8110005E99266A630A5E19AE0FAA78F06CF5A0FCAC66841D13BB92B76B204B4DF156D34AA38754E19ED0FBBD26A4514F2B2D26379F7087A66C5270E7E800E8077A314B4897767C95370006DB4F23D95D25E3105541227ECC959D08DA1932A8909EB9569E715D8DE1989BC51C4D3B04F3B1138FE7BEC8EBB4A335216C151347922C0BBC63242EA20C286B5634E6D37B23353A0EFED24EF7DEE460110270B1EA1E8F898FC0421CEBB2AD493C1CDC8DA1ABB2DA68241DF5A719666D6EC9E67447AA65A2DADFC5C88B538C6C722FE273FE877CD209C462AB5FF6D84731EA371F23D35F7AA91C5696A6C0C7198A5E900F1EC2D7EEB1B789E9704D6D6260C9557C46AC3C08699F857793CF714D090DBAD4EE519432E92BBEB5F30FC63DB765A527D5666ED709731A0DD4B14A60EB834BD8A0FC727F928FBC95D60F5A8A9E9FA90633BAFA369CCB52B7FA7D163ABF878A0C20ADCB03106B5B42A6BED7C0EC74E09A05BAB948799F4AC8239A8AF81368A975CDB3E186CFF8517756DBD3E4671DC63BFACA7E745B4BCA5C88BCB9C1D59A720BE7EB3CDD0F12364869384CC547A66250C6AD6F755253C0F013FF55C44A1506E9560348CCD1DF441A5E326AC0AD2A58364B49D49129B5EBB05DD215740AD599248A53D5DE87BE9371BCD1DBD7C3808D35FAD19B711B0E4E32B71DFD69577FB9DF1D2E3C43E0C2A2260D648AC1EAD2E316D5CCA433E5EAD7AF5D1423D8530B8D7C0C25F67E3B7C19CE916064ED961DC5CE80141BABF178FFADBA025F8EBBDD8DF8F876B3E75877C1832E5490428749D864521E0726244C09615DB2EB8F14840F2AE363E77C820064FBFC2D01D2091AD9F10A66FE1FD028C2CED75D22676903E3B74A8F5FF2EFB8C6B28880F22369282AD71F276BEFC352722AD0B02E3A0A9B161E7F25D7AC3629C2EB9E20955C8470490AB3A5BB22D529F5C91E31685C4671ECB7A347CE3A0619F4E94651792A8C4107FAAFD377BCE898D6C1FF8F0A29DC06BECE11B6DF16BD39553C467F07040A06ED1807BE3CB05B52DD7307F2198D682AB6EBD6ADBD86FBA53CB94927A5D99ACE94E31F727DEF8565660786276B5FF6DF71CCDA85325718B1CF8BF4ED88A194F3D6EE12D5844C8CB241DE02C64BFE11ED333E7D7F4A84AB478D0CA93315DE88389F7A759D0E4A0A8D93A0E962BF6297C1CDFB3D2BE4A5D1A3620A07ABC4AEC939CF187F19A41110C3FBFD72C7239AA8A56758438B69551C8A5A63903994CA3353BF87279D38BD7B7BFF1ABFB6EECB8B58E0E1A99D720DAA057317F4D955FD55D63A2CBB54C19664D90637E7349F2C5E110805DB0CEBC9CD2A6EAA9DD7C28DF6E312CE6808AEC236B61A6A3898EA9DA89A13A15D3475186AF885D39F33D213A78FB7931DA2D6D64CB0E18C3C4F16F67749DDB0A1D57184C329151700718481B147983F4CECD9AE24E715620614EA81422C2475E0D0F2950795D70B15E184FB4372073EDF3A67C27113346B5FC6120529711E23867A0D170B9272CE7132E389F39D108E9A3941C52954079B8E0F97DC974C522A39AB6C613772335A1F25E4D273B6DBD4FF48C9939436BEF942F53E99684F51288419206F067A643FE1F434D8CB01223B4D20D6E3F58C8BD84C0DC1D70DE553FB4DD9EB910AF4D13DD78655792431B1F9312AEF9824318CA4DE8C68905246104E2AA007F9D3E284989A1F0006FDDF57ECFC960A253D987DE77D986DA6002A30E907D246C6DD6FFBDBE1B23F430DEA6A0652836A712DC3AE5DE1A690B964F5C35879F62805068E26B339A05D7BD2B9F16AE5753D83BF768705DDEF6BE9834EA1D2FB3DDF4C8908F79F17054EE74665BF2281434AF50E826ECD5B5F4DFE2920E05A9B1A34E086159F4D2F0725383228EE0BCDA605744DAEF998FD53F071DDAB185B51EABCBF47C386ECACE2ABE62F4A0E2BA1E412D864136F9B95D8120ADDB7775A3EB73E209208F38C88BE13615054931F87E56F0A775644BD71B1E32937FBBEC608FA079633094ED010F201BAB7DCFE5F152C7C496600758AC3CD3164E57EAE0F7619237A9FB05D21DD3F3482288F21619D7B670FDA75CE4A1F5543DBE4321026CB5F7CE344E3FBF598536436DA6DB764083A3CF20BF03EC1F1825403B2D231A51BBAAF409548249BB8316B30AA696D6CBE418C68E78190A1C771E14A8CA077780AB9CCDF8D2143B30AA0AE994390C00CE67691BB7F7BE4566FE4C8B75196ED36929B802841CE9270639D3175A99FA5720B6FAA8E4D224438D97AA01AF599372449122CCC43C3CDFD14817677816D6D15135B1BAECD12B7B1E8CB183377F4286814918472C368DB70ABF8A1BA1588AF8C5A2AA332F160C4B444B12B9BF7B337C45FC49D6EB9F53E1F8B7AF8ED998A8594B8F14FE1655FD2EE07988F7DBA6BDB3EA3E3BADDE8F105EF40DB46F40D2AFBF4ACE2A1DF7E8358AAFF890AC340BA8887CE19002EA0DB7FA767A2F43866B7764FAA8EDEF4AFB87D0265017951207A9649AE24F314ADF4FC7BF8AC7AC83A958F54C904EB73F99D1DCFEA404CA702B8663D7C82BE70E473CE0B9D108B5B5B4D8FCDE49E01E6BD5FB33167DE1BC0D763E321A4545D5727967A70327374577B98C36910866FFF7036EEF229A571445F7BEDFBA0826A49C91B1E40012058CFE86DC0E1A3A0E32A7AB7162E3C7B633CB0455FE322FD42EC71C8D275AF13BE5B2DBA4C597F4F06625860190D4236C943ED5278A556578B9F11A9F7256D7D1AFCCC584B8F44D3FBAE5D607FE536632F83D3EC1650052ACD0530E142D75024FD1C5CA4CDC49B7F905FBE2BC9DD0FB2B443785CC57213A66D7883C0731EDB70C4E43779611D483DFC24CCC44AB6896181F854A8021FFF0B1B84B8467B8615093B281465ACE0253BF0335266DC2F3CDA40E706A30130504E6242C46555BABB1C3C5D6F600060E1D21313B505C5F6FD4D6E4F0F1FF2D4A505476799DB4C6D3D5DBE9EDF1FAFE141A2435494F6BB5CCD6E4ECFD000000000000000000000000000000000000000000000B1C2D3A",
    );
    let dn_sig_ph = hex_bytes(
        "C7B104A3CB58C8C5E689D03F49B58A0EC61360F09FC3A35A724F69160CC455E45BD012134798CEA23B23DEDF7318F0770BB7BA339276B77DC76200AB0D1C6D1265A7CB512A15CEFEB224F0DA1B5C500FDB73B2E71CD2CCFE1CC083D39F65D5CFEBBD2C83303ED7D11F479F41304CF5F51DF398CA0AE7C15BF24042443E3C6A6C339EBCA396440F5E6F8235C84A13BD7C7157FD06A37375A914DAF5F4F8C5786E518289B565DBF645B2BB7F66EF3195AD3CB225043DD21AC4F16052F3EF6AFFA6D1B85F638CD6AEE4EE848B44959D54DF1DCF6C84E1357278DC735F60ABECB8F7BFC600CB20BC5F7C1F0825CCACA2F5EA0098BE779CE7D473DF39CFB9C3E8AD5A8A9CB62D413C77BDC45B803ABF127246D5A9F8E4BC8C9D6766460AD914D3292FFF9DF1C283B3DCC97EA73F51A0BE9C6C31F1649626525A5D35292ED16117D672D17B8467D2463A727DE83579AADD41C62FDA4A2F030F66217BEC773D0A5778F4A4AF83E74489FFD65BCB9963CFAC3256E930FEC3322408D9D85C2DEAB9A1FD362B7C746C06CA231D2F980463BA843871BABDA386F4355437F4F882A7B8F8D983463C665BC026C00820FA0FF8F35342B0A6F8C5EF8C017223185516079F998C7A0C8B47E40C9D438736A429DE8B299378208B2A82AC533E5DB2AEA2F67AD5236DE1EDDB8C564B2D344CAE0688213744898952878FD8F067A1D2A2922CB2BFD71F2812C4FD1755EBF77101C2589321804952F644609043E9A06B8489859C73F1A9CE198ED0FD82A9036EC4C551A1D83487578E9D80A887BAB35BEBBBDE8A25FACDC5B9C0AC95C1572A869C7BBCF54E0444F98AF01EF632EC3251D01C292CCC2DB5B8627A26BE0CB6C99A780FFC2CF1BD8FD7A1887D9043F06973366723CD19F5B3E6007663524397058B244D7E484746D1EB47B627A13160197C23086FFBDA41DB48F5E6DCB261AC0196B08A00F51EB60590F9DFF35586CDE8269AE3074B30E96A4B42590F740BD6B97890822E6C65298FE0A658D31FDD70CD9AFBF0C66D0A71A3B375A0D802F52FD5AD56027B5A218A6B782C99B99575CDF2EA5502FD22A99A295A3CB5F871A81745239569266F58FC556A7E1B8E29781034A94158749AB7570E1EBBD0C01BE65DCF86193FBCF19BC2136BEDAE6530D44B711A26E0553DFDF396B498D4648708C7E7C9A1796EA052340D6F70E6B7C2C2A9F37E2748557FA6182E1B608F4B70C7A6F3D3AC42014D8CED62BAF01CBA368A374FD9357BC5BD7FD9D2424CD8C9AE8BB5DABA63BA5CBB00D6AC97484C0777A069C3EB77127659DBB888E8D139900A44C58BBF155C5728F4631C49439FBBD3BAECAD6CCDB13CC6041AF7291A64E866A2A5CC1B5E8B956EEAF1F212FDF23FC2CD727459F32913FD5AFC556ED435491D8FCC9AC8C91C4607BC0A12D6A34A783A2C98450BB108A1041E6252EF36CB29AABCBB00BA8B2933D7C3A2953A6D12B9026B93798D4B68D83CFAB5844611BF37000E5441A9B55C2A732CD019CC574266AE7DEF9593A21AE27181849AFED34AA4EC398E51020DF390D8BC2AB054D5191C18E9C8C9623FD13932AEC97073AF5A0CAF5D13E7DA7CD1BB38080FE806F8B90967161EE15F6B0143E190CFEA16C088AC4933A0D107E46B580463EC975E0A0BE85D61C28F23F63FA03E3806219CB4F579B77E435A97C1BE89518FCD5645DF6BD9667992EE548C48D6125343EDA16B4FE22ECCB782776528577BFA6E11CADBA9166C8947ECE9057A4BCCA15F6EAFF003ACC5B112B7A764FDC4360183992B7EFFB73EA6C4346C2A88D969BFA9869674DB4154E4AF2C91B8BE8C09983A82CB43D273533D7B3406DFEBBB33B6B4EA2C89796F798EA9B5BCEF9A795538A08E2B7A8ED0876C18932B820B6404D73969F0427DBE5D0AC9CFD7889CEAB44D616C4D3FEA9C5434D62CB20ED04E2BBAB4DF60CF839C64E427B8E8568B5A2BF79188C56CC1D7159282CA1C74B462D6D992C4394DEC34078CBDFF84ED241FBC5B7094CC590FE53FB982D58FAB79155A776A7843EFFBC29E2F43D4355D8F6862FCE3352F0AD87C24B78B413E03E4E3E9B44A84740D6AA530A110D538B15DC84D689401660AE2F65041D30E058149A9B98B49527F695EDB2D7888634CFD7D1DBE59CD92047815D961E243DDA3D5EC78D2F0F24DFB91B1D080F56B737BC066CF74893DAD5FF95128A937222AF52D81F71EACF0AB98EB42DED4C12B8CC8F128130EB9139EC797F6A9B826E66366B6F8C0EBA210F596A4118CC66962105A572A4A125464343692D690D28715AE480E9DF5D4D5BC231AD304635C9A23B66E217E4CA21C90884BA46C0622B30BB302F5499155938ADFFEE4D2369B729483B77F441FD2AC5DB9EBC0A69C25B14FEE544C77D27928B5C33C442FE4484664FF8518D2427C9042D02C96932B29FC31DD245ECB9B1AC1ADC92570498827852DE9622A0A5B13067F9B5A5ABA65E91CAF726AC03317A33A25FDB1C10C5869F8ADDBC2A6F841D699F4BC250D0F42CEE9B5EA4A2247F1409E4490C6BB50DBA561D24F9D3CB91E02525FA088EDC8DBF3AB038303D82B28B1D41F4F8586ACD4DC319D53DC9F6CBD738CDB75C034FBB86C836B93FBF46D2E49A87209D34EC3D02733DE2AC4FE62617AC77A3191E344120FB0A572918BA511F9899A9C3176630D83FC560BC245E05C48100C2BA558C6FA4ECE0AFCE0A78484981E092B41CFD7CA5D2F098C49319D3F497A64583BAA073D0A3FBB6C4168CF7B9CAF54FB82346E5483F42048F2AE6017EF326A618B38F8B4F73E837E38F67E3CF2873E10FD1A9263ED0AFA5E25A0E45FA29AAFF86A33EDE8ECB1146039E5D794991F31B302D43264C46B30EC3080DC0DB24C160FAC74A161EE94ACD0FB5BAA7BA04E4112BD71429A0DE2D1D8FA488B0DA6543DF9D6C3C59CCCED361EDBE382201A009E86F95A4F40FE06ABAE9E04DAEA462CECE7A00CE2B16FB4E20C2E1E5654D6A338BF4FE3A8A65CA4764EE926BA2B3872C609DEAC808F2CD9D55E50790CA83B214A9B78E0A89D873AB3653B486D0CD3E71D5FFBC95D72F3E9DE1805DC99A8B8EF3F4D0C35BF95F09085EFDEA8DE95190AA354713BFD16F7E6108761B68E37C57AD131F31A9D7A64B3318CF8AB70BB63841A6A79AC9A99E40D495EBC5CE40D28FE851ACB2AABD44114DD6AF2D0019C67FB6EB92328903AD52D3A712E4BD9A08D4E82B533FA44AE4C7F5D644578015A270D8D8BE36A82A4B22DCBA58577626DB2552231CFDD3F786FA3D0724C5DA7BB4AE7572B4CD8B3701D11CA809A5D450E0515C54E486E989DB9C6DCE1F2FAFE01102536373B47555E919CA3A5A9BAD0DEE0E6E83D447879828384989C9FADC0CBE4F6FE09163357687A819A9EA8C9CDDAE8F7FD00000000000000000000000000000000000B1F2F3F",
    );
    let dn_digest = PqcPreHashAlgorithm::Sha256.hash_message(dn_msg);
    let cross_ok = dsa.verify_data_with_context(dn_msg, &dn_sig_pure, dn_ctx) == Ok(true)
        && dsa.verify_pre_hash(&dn_digest, &dn_sig_ph, PqcPreHashAlgorithm::Sha256, dn_ctx)
            == Ok(true);
    crate::assert_true(
        cross_ok,
        "MLDsa44 .NET 11 実機 SignData / SignPreHash 署名クロス検証一致",
    );
}

fn test_mldsa_all_variants_modes() {
    let seed32 = seq_bytes(0x21, 32);
    let msg = b"dotrs-pqc-mldsa-test-message";
    let ctx = b"dotrs-context";
    let ctx255 = vec![0x42u8; 255];
    let ctx256 = vec![0x42u8; 256];
    let zero_rnd = [0u8; 32];
    let nz_rnd = [0xABu8; 32];

    for alg in MLDsaAlgorithm::ALL {
        let Ok(dsa) = MLDsa::import_private_seed(alg, &seed32) else {
            crate::assert_true(false, "MLDsa 鍵導出");
            return;
        };
        let pk = dsa.export_public_key();
        let Ok(pub_only) = MLDsa::import_public_key(alg, &pk) else {
            crate::assert_true(false, "MLDsa 公開鍵インポート");
            return;
        };

        let Ok(sig_det1) = dsa.sign_deterministic(msg, &[], &zero_rnd) else {
            crate::assert_true(false, "MLDsa 決定論署名 1");
            return;
        };
        let Ok(sig_det2) = dsa.sign_deterministic(msg, &[], &zero_rnd) else {
            crate::assert_true(false, "MLDsa 決定論署名 2");
            return;
        };
        let Ok(sig_nz) = dsa.sign_deterministic(msg, ctx, &nz_rnd) else {
            crate::assert_true(false, "MLDsa 非ゼロ rnd + Context 署名");
            return;
        };
        let Ok(sig_hedged) = dsa.sign_data(msg) else {
            crate::assert_true(false, "MLDsa Hedged 署名");
            return;
        };
        let Ok(sig_ctx255) = dsa.sign_data_with_context(msg, &ctx255) else {
            crate::assert_true(false, "MLDsa 255B Context 署名");
            return;
        };
        let ctx256_err = dsa
            .sign_data_with_context(msg, &ctx256)
            .err()
            .map(|e| e.kind())
            == Some(CryptoErrorKind::InvalidParameter);

        let mut bad_sig = sig_det1.clone();
        if let Some(b) = bad_sig.get_mut(0) {
            *b ^= 0x01;
        }

        // 外部 mu / sign_internal
        let tr = Shake256::hash::<64>(&pk);
        let mut mp = Vec::with_capacity(2usize.saturating_add(msg.len()));
        mp.push(0x00);
        mp.push(0x00);
        mp.extend_from_slice(msg);
        let mut mu_in = Vec::with_capacity(64usize.saturating_add(mp.len()));
        mu_in.extend_from_slice(&tr);
        mu_in.extend_from_slice(&mp);
        let mu = Shake256::hash::<64>(&mu_in);
        let internal_ok = dsa
            .sign_internal(&mp, &zero_rnd)
            .is_ok_and(|s| s == sig_det1 && pub_only.verify_internal(&mp, &s));
        let mu_ok = dsa
            .sign_mu_with_rnd(&mu, &zero_rnd)
            .is_ok_and(|s| s == sig_det1 && pub_only.verify_mu(&mu, &s) == Ok(true));

        let name = format!("MLDsa ({alg}) 決定論・Hedged・Context・internal・mu 検証");
        crate::assert_true(
            sig_det1 == sig_det2
                && pub_only.verify_data(msg, &sig_det1) == Ok(true)
                && pub_only.verify_data(msg, &sig_hedged) == Ok(true)
                && pub_only.verify_data_with_context(msg, &sig_nz, ctx) == Ok(true)
                && pub_only.verify_data_with_context(msg, &sig_nz, b"other") == Ok(false)
                && pub_only.verify_data_with_context(msg, &sig_ctx255, &ctx255) == Ok(true)
                && pub_only.verify_data(msg, &bad_sig) == Ok(false)
                && ctx256_err
                && internal_ok
                && mu_ok,
            &name,
        );
    }
}

fn test_mldsa_prehash_and_strict_rejects() {
    let seed32 = seq_bytes(0x77, 32);
    let Ok(dsa) = MLDsa::import_private_seed(MLDsaAlgorithm::MLDsa65, &seed32) else {
        crate::assert_true(false, "MLDsa65 PreHash テスト用鍵");
        return;
    };
    let msg = b"hash-ml-dsa-payload";
    let ctx = b"ph-ctx";

    let mut all_ph_ok = true;
    for ph in PqcPreHashAlgorithm::ALL {
        let digest = ph.hash_message(msg);
        let sig_ok = dsa
            .sign_pre_hash(&digest, ph, ctx)
            .is_ok_and(|s| dsa.verify_pre_hash(&digest, &s, ph, ctx) == Ok(true));
        let data_ok = dsa
            .sign_data_pre_hash(msg, ph, ctx)
            .is_ok_and(|s| dsa.verify_data_pre_hash(msg, &s, ph, ctx) == Ok(true));
        if !sig_ok || !data_ok {
            all_ph_ok = false;
        }
    }
    let bad_ph_len = dsa
        .sign_pre_hash(&[0u8; 31], PqcPreHashAlgorithm::Sha256, ctx)
        .err()
        .map(|e| e.kind())
        == Some(CryptoErrorKind::InvalidParameter);
    crate::assert_true(
        all_ph_ok && bad_ph_len,
        "MLDsa65 HashML-DSA 全 8 プリハッシュ種別・長さ不一致拒否",
    );

    // §7.2 非正規ヒント署名拒否 (ML-DSA-65: sig_len=3309, omega=55, k=6, h_start=3248)
    let Ok(valid_sig) = dsa.sign_deterministic(msg, &[], &[0u8; 32]) else {
        crate::assert_true(false, "MLDsa65 ヒント改ざん元署名");
        return;
    };
    let h_start = valid_sig.len().saturating_sub(55 + 6);

    // 1) 未使用ヒントパディング非ゼロ
    let mut pad_bad = valid_sig.clone();
    if let Some(slot) = pad_bad.get_mut(h_start.saturating_add(54)) {
        *slot = 1;
    }
    // 2) ヒント添字の非単調増加（limit=2, idx0=5, idx1=5）
    let mut mono_bad = valid_sig.clone();
    if let Some(tail) = mono_bad.get_mut(h_start..) {
        tail.fill(0);
        if let Some(s) = tail.get_mut(0) {
            *s = 5;
        }
        if let Some(s) = tail.get_mut(1) {
            *s = 5;
        }
        for k_i in 0..6usize {
            if let Some(s) = tail.get_mut(55usize.saturating_add(k_i)) {
                *s = 2;
            }
        }
    }
    // 3) ヒント総数 > omega (limit = 56)
    let mut omega_bad = valid_sig.clone();
    if let Some(tail) = omega_bad.get_mut(h_start..) {
        tail.fill(0);
        if let Some(s) = tail.get_mut(55) {
            *s = 56;
        }
    }
    // 4) ||z||_inf 境界違反 (z[0] = 0 -> gamma1 になるため >= gamma1 - beta)
    let mut z_bad = valid_sig.clone();
    if let Some(slice) = z_bad.get_mut(48..53) {
        slice.fill(0);
    }

    // 拡張秘密鍵の t0 / tr 破損拒否
    let Ok(sk) = dsa.export_secret_key() else {
        crate::assert_true(false, "MLDsa65 sk エクスポート");
        return;
    };
    let mut sk_bad_tr = sk.to_vec();
    if let Some(s) = sk_bad_tr.get_mut(70) {
        *s ^= 0x01;
    }
    let mut sk_bad_t0 = sk.to_vec();
    let last_sk = sk_bad_t0.len().saturating_sub(1);
    if let Some(s) = sk_bad_t0.get_mut(last_sk) {
        *s ^= 0x01;
    }

    // PKCS#8 3 形式往復 & both 不整合拒否
    let Ok(p8_both) = dsa.to_pkcs8_both_der() else {
        crate::assert_true(false, "MLDsa65 PKCS#8 both 出力");
        return;
    };
    let Ok(p8_pem) = dsa.to_pkcs8_pem() else {
        crate::assert_true(false, "MLDsa65 PKCS#8 PEM 出力");
        return;
    };
    let spki_pem = dsa.to_spki_pem();
    let mut bad_both = p8_both.to_vec();
    let last_b = bad_both.len().saturating_sub(1);
    if let Some(s) = bad_both.get_mut(last_b) {
        *s ^= 0x01;
    }

    crate::assert_true(
        dsa.verify_data(msg, &pad_bad) == Ok(false)
            && dsa.verify_data(msg, &mono_bad) == Ok(false)
            && dsa.verify_data(msg, &omega_bad) == Ok(false)
            && dsa.verify_data(msg, &z_bad) == Ok(false)
            && MLDsa::import_secret_key(MLDsaAlgorithm::MLDsa65, &sk_bad_tr)
                .err()
                .map(|e| e.kind())
                == Some(CryptoErrorKind::InvalidPrivateKey)
            && MLDsa::import_secret_key(MLDsaAlgorithm::MLDsa65, &sk_bad_t0)
                .err()
                .map(|e| e.kind())
                == Some(CryptoErrorKind::InvalidPrivateKey)
            && MLDsa::from_pkcs8_der(&p8_both).is_ok_and(|k| k.has_private_seed())
            && MLDsa::from_pkcs8_der(&bad_both).err().map(|e| e.kind())
                == Some(CryptoErrorKind::InvalidPrivateKey)
            && MLDsa::from_pem(&p8_pem).is_ok_and(|k| k.has_private_key())
            && MLDsa::from_pem(&spki_pem).is_ok_and(|k| !k.has_private_key())
            && format!("{dsa:?}").contains("MLDsa65"),
        "MLDsa65 §7.2 非正規署名 4 種拒否・秘密鍵 t0/tr 破損拒否・PKCS#8 3 形式往復",
    );
}

pub(crate) fn run() {
    test_mldsa_sizes_and_dotnet_kat();
    test_mldsa_all_variants_modes();
    test_mldsa_prehash_and_strict_rejects();
}
