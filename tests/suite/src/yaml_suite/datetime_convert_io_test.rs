use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use dotrs::System::IO::{Cursor, TempDirectory};
use dotrs::System::Text::Yaml;
use dotrs::System::Text::Yaml::*;
use dotrs::System::{DateOnly, JstDateTime, OffsetDateTime, TimeOnly, UtcDateTime};

use super::TestHarness;

struct ServiceCfg {
    name: String,
    ports: Vec<u16>,
    enabled: bool,
}

impl FromYaml for ServiceCfg {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        let mut dec = YamlMappingDecoder::from_value(value)?;
        let name = dec.require::<String>("name")?;
        let ports = dec.require::<Vec<u16>>("ports")?;
        let enabled = dec.optional_or::<bool>("enabled", true)?;
        dec.finish_strict()?;
        Ok(Self {
            name,
            ports,
            enabled,
        })
    }
}

impl ToYaml for ServiceCfg {
    fn to_yaml(&self) -> YamlValue {
        let mut m = YamlMapping::new();
        let _ = m.insert("name", self.name.as_str());
        let _ = m.insert("ports", self.ports.to_yaml());
        let _ = m.insert("enabled", self.enabled);
        YamlValue::Mapping(m)
    }
}

struct RootCfg {
    services: ServicesMap,
}

struct ServicesMap {
    web: ServiceCfg,
}

impl FromYaml for RootCfg {
    fn from_yaml(value: &YamlValue) -> YamlResult<Self> {
        let mut dec = YamlMappingDecoder::from_value(value)?;
        let mut svcs = dec.submapping("services")?;
        let web = svcs.require::<ServiceCfg>("web")?;
        svcs.finish_strict()?;
        dec.finish_strict()?;
        Ok(Self {
            services: ServicesMap { web },
        })
    }
}

pub(crate) fn run(h: &mut TestHarness) {
    // !!timestamp 明示タグ
    let explicit_ts = "\
dt: !!timestamp 2026-12-21T05:50:10+09:00
utc: !!timestamp 2026-12-20T20:50:10Z
d: !!timestamp 2026-12-21
t: !!timestamp 05:50:10.123
";
    h.check(
        Yaml::parse(explicit_ts).is_ok_and(|v| {
            let dt_ok = v
                .get_path_datetime("dt")
                .and_then(|d| d.to_offset_date_time().ok())
                .is_some_and(|odt| odt.offset_minutes() == 540);
            let utc_ok = v
                .get_path_datetime("utc")
                .and_then(|d| d.to_utc_date_time().ok())
                .is_some_and(|u| u.to_ymd_hms() == (2026, 12, 20, 20, 50, 10));
            let d_ok = v
                .get_path_datetime("d")
                .and_then(|d| d.to_date_only().ok())
                .is_some_and(|d| d.to_ymd() == (2026, 12, 21));
            let t_ok = v
                .get_path_datetime("t")
                .and_then(|d| d.to_time_only().ok())
                .is_some_and(|t| {
                    t.hour() == 5
                        && t.minute() == 50
                        && t.second() == 10
                        && t.nanosecond() == 123_000_000
                });
            dt_ok && utc_ok && d_ok && t_ok
        }),
        "!!timestamp 明示タグと dotrs 日時型変換",
    );

    // Core Schema の String からの parse_datetime()
    h.check(
        Yaml::parse("d: 2026-02-28\n").is_ok_and(|v| {
            v.get("d").is_some_and(|node| {
                node.is_str()
                    && node
                        .parse_datetime()
                        .and_then(|d| d.to_date_only())
                        .is_ok_and(|date| date.to_ymd() == (2026, 2, 28))
            })
        }),
        "Core Schema の日時文字列から parse_datetime() 取得",
    );

    // CoreWithTimestamp スキーマ（クォート付きは String のまま）
    let ts_opts = YamlParseOptions::new().with_schema(YamlSchema::CoreWithTimestamp);
    h.check(
        Yaml::parse_with_options(
            "d: 2024-02-29\nt: 12:34:56\ndt: 2026-12-21T09:00:00+09:00\nq: \"2026-12-21\"\n",
            &ts_opts,
        )
        .is_ok_and(|v| {
            v.get("d").is_some_and(YamlValue::is_datetime)
                && v.get("t").is_some_and(YamlValue::is_datetime)
                && v.get("dt").is_some_and(YamlValue::is_datetime)
                && v.get_path_str("q") == Some("2026-12-21")
        }),
        "CoreWithTimestamp: 未クォート日時自動解決とクォート保護",
    );

    // 実カレンダー不正日時（非閏年 2/29・13 月・25 時）拒否
    h.check_err_kind(
        &Yaml::parse_with_options("d: 2026-02-29\n", &ts_opts),
        YamlErrorKind::InvalidDateTime,
        "非閏年 2026-02-29 は InvalidDateTime で拒否",
    );
    h.check_err_kind(
        &Yaml::parse("d: !!timestamp 2026-13-01\n"),
        YamlErrorKind::InvalidDateTime,
        "不正月 2026-13-01 は InvalidDateTime で拒否",
    );
    h.check_err_kind(
        &Yaml::parse("t: !!timestamp 25:00:00\n"),
        YamlErrorKind::InvalidDateTime,
        "不正時刻 25:00:00 は InvalidDateTime で拒否",
    );

    // dotrs 日時 5 型双方向往復（OffsetDateTime / UtcDateTime / JstDateTime / DateOnly / TimeOnly）
    let odt = OffsetDateTime::from_ymd_hms_nano_offset(2026, 12, 21, 5, 50, 10, 500_000_000, 540);
    let utc = UtcDateTime::from_ymd_hms_nano(2026, 12, 20, 20, 50, 10, 500_000_000);
    let jst = JstDateTime::from_ymd_hms_nano(2026, 12, 21, 5, 50, 10, 500_000_000);
    let date = DateOnly::from_ymd(2026, 12, 21);
    let time = TimeOnly::from_hms_nano(5, 50, 10, 250_000_000);
    let dt_roundtrip = match (odt, utc, jst, date, time) {
        (Some(o), Some(u), Some(j), Some(d), Some(t)) => {
            YamlDateTime::from(o).to_offset_date_time().ok() == Some(o)
                && YamlDateTime::from(u).to_utc_date_time().ok() == Some(u)
                && YamlDateTime::from(j).to_jst_date_time().ok() == Some(j)
                && YamlDateTime::from(d).to_date_only().ok() == Some(d)
                && YamlDateTime::from(t).to_time_only().ok() == Some(t)
        }
        _ => false,
    };
    h.check(
        dt_roundtrip,
        "dotrs 本体日時 5 型 (Offset/Utc/Jst/DateOnly/TimeOnly) 双方向往復",
    );

    // パス探索: ドットエスケープ & クォートセグメント & セグメント配列
    let dot_key_yaml = "\"api.v1\":\n  \"host.name\": localhost\n  list: [x, y]\n";
    h.check(
        Yaml::parse(dot_key_yaml).is_ok_and(|v| {
            v.get_path_str("api\\.v1.host\\.name") == Some("localhost")
                && v.get_path_str("\"api.v1\".'host.name'") == Some("localhost")
                && v.get_path_segments(&["api.v1", "list", "1"])
                    .and_then(YamlValue::as_str)
                    == Some("y")
        }),
        "パス探索: ドットエスケープ / クォート / セグメント配列",
    );

    // FromYaml / ToYaml 正常系
    let cfg_yaml = "services:\n  web:\n    name: api\n    ports: [80, 443]\n";
    let decoded_cfg = Yaml::from_str::<RootCfg>(cfg_yaml);
    h.check(
        decoded_cfg.is_ok_and(|c| {
            c.services.web.name == "api"
                && c.services.web.ports == vec![80, 443]
                && c.services.web.enabled
        }),
        "FromYaml / YamlMappingDecoder: 正常デコードと既定値",
    );

    // ToYaml 往復
    let svc = ServiceCfg {
        name: String::from("worker"),
        ports: vec![8080, 8081],
        enabled: false,
    };
    h.check(
        Yaml::to_yaml_string(&svc).is_ok_and(|s| {
            Yaml::from_str::<ServiceCfg>(&s).is_ok_and(|back| {
                back.name == "worker" && back.ports == vec![8080, 8081] && !back.enabled
            })
        }),
        "ToYaml -> from_str 構造体往復一致",
    );

    // フルキーパス付きエラー (`services.web.ports.0`)
    let bad_port_yaml = "services:\n  web:\n    name: api\n    ports: [not_a_port, 443]\n";
    let bad_res = Yaml::from_str::<RootCfg>(bad_port_yaml);
    h.check(
        match bad_res {
            Err(e) => {
                e.kind() == YamlErrorKind::TypeMismatch
                    && e.key_path() == Some("services.web.ports.0")
            }
            Ok(_) => false,
        },
        "FromYaml エラー時にフルキーパス 'services.web.ports.0' を生成",
    );

    // 必須キー欠落 / 未知キー拒否 / 数値範囲外
    h.check_err_kind(
        &Yaml::from_str::<ServiceCfg>("ports: [80]\n"),
        YamlErrorKind::KeyNotFound,
        "FromYaml: 必須キー欠落は KeyNotFound",
    );
    h.check_err_kind(
        &Yaml::from_str::<ServiceCfg>("name: a\nports: [80]\nextra: 1\n"),
        YamlErrorKind::UnknownKey,
        "YamlMappingDecoder::finish_strict: 未知キーを UnknownKey で拒否",
    );
    h.check_err_kind(
        &Yaml::from_str::<ServiceCfg>("name: a\nports: [70000]\n"),
        YamlErrorKind::ValueOutOfRange,
        "FromYaml: u16 範囲外ポートは ValueOutOfRange",
    );

    // ストリーム I/O (`read_from` / `write_to` / `read_all_from` / `write_all_to`)
    let sample = Yaml::parse("app: dotrs\nver: 1\n");
    let stream_ok = match sample {
        Ok(val) => {
            let mut out = Cursor::new(Vec::<u8>::new());
            if Yaml::write_to(&mut out, &val).is_err() {
                false
            } else {
                let mut reader = Cursor::new(out.into_inner());
                Yaml::read_from(&mut reader).is_ok_and(|back| back.structural_eq(&val))
            }
        }
        Err(_) => false,
    };
    h.check(stream_ok, "ストリーム I/O: write_to / read_from 往復一致");

    // 一時ファイル I/O (`load_file` / `load_all_file` / `save_file` / `save_atomic_file` + Document)
    let file_ok = match TempDirectory::create() {
        Ok(tmp) => {
            let p1 = tmp.path().join("single.yaml");
            let p2 = tmp.path().join("multi.yaml");
            let p3 = tmp.path().join("doc.yaml");
            let val = Yaml::parse("k: v\nn: 7\n").ok();
            let raw_doc = "# header\napp: demo # comment\n";
            match (val, YamlDocument::parse(raw_doc)) {
                (Some(v), Ok(doc)) => {
                    let s1 = Yaml::save_file(&p1, &v).is_ok()
                        && Yaml::load_file(&p1).is_ok_and(|x| x.structural_eq(&v));
                    let s2 = Yaml::save_atomic_file(&p1, &v).is_ok()
                        && Yaml::load_file(&p1).is_ok_and(|x| x.structural_eq(&v));
                    let docs = vec![YamlValue::from(1i64), YamlValue::from("two")];
                    let s3 = Yaml::save_all_file(&p2, &docs).is_ok()
                        && Yaml::load_all_file(&p2).is_ok_and(|d| d.len() == 2);
                    let s4 = doc.save_atomic_file(&p3).is_ok()
                        && YamlDocument::load_file(&p3)
                            .is_ok_and(|d| d.to_yaml_string() == raw_doc);
                    s1 && s2 && s3 && s4
                }
                _ => false,
            }
        }
        Err(_) => false,
    };
    h.check(
        file_ok,
        "ファイル I/O: save_file / save_atomic_file / load_file / load_all_file / YamlDocument",
    );
}
