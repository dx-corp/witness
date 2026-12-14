use std::{fs, io::Write, path::PathBuf, process::Command};
use witness::{
    digest::sha256,
    output,
    signer::{Key, Signer},
    statement::Collected,
};
use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

pub(crate) const MEMBERS: &str = "example/alpha\nexample/bravo\n";
pub(crate) const DIFFERENT: &str = "example/alpha\nexample/charlie\n";
pub(crate) const OBSERVED: &str = "2026-12-14T03:07:39.425939349Z";
const INDEX: &str = r#"{"auditId":"audit-a","controlId":"EX-03","documents":[]}"#;

// Same columns, two-test layout and comparison labels as a downloaded control
// workpaper. The original census, public key and ZIP are built locally per test.
pub(crate) struct Example {
    pub(crate) dir: tempfile::TempDir,
    pub(crate) census: PathBuf,
    pub(crate) manifest: &'static str,
    pub(crate) rows: String,
    pub(crate) list: String,
}

pub(crate) async fn example(
    key: &impl Signer,
    pem: &str,
    visibility: &str,
    finished: bool,
    different: bool,
) -> Example {
    requested_example(key, pem, visibility, finished, different, None).await
}

pub(crate) async fn requested_example(
    key: &impl Signer,
    pem: &str,
    visibility: &str,
    finished: bool,
    different: bool,
    challenge: Option<String>,
) -> Example {
    let dir = tempfile::tempdir().unwrap();
    let mut data = Collected::new("github", "org:example".into(), "repositories", "mock").unwrap();
    data.ids = MEMBERS.lines().map(String::from).collect();
    data.predicate.observed_at = OBSERVED.into();
    data.predicate.challenge = challenge;
    data.predicate.traversal_complete = finished;
    data.predicate.complete = finished && visibility != "Shortfall";
    data.predicate.coverage = match visibility {
        "Unknown" => "unknown",
        "Shortfall" => "shortfall",
        _ => "known_total",
    }
    .into();
    let census = output::write(data, &dir.path().join("evidence"), key)
        .await
        .unwrap();
    fs::write(dir.path().join("public-key.txt"), pem).unwrap();
    let spki = pem
        .lines()
        .filter(|s| !s.starts_with('-'))
        .collect::<String>();
    use base64::{Engine, engine::general_purpose::STANDARD};
    let key_hash = sha256(&STANDARD.decode(spki).unwrap());
    let list = if different { DIFFERENT } else { MEMBERS };
    let mut rows = String::from(
        "Test ID,Section,Record,Field,Value,Recorded by\r\n\
         repo-other,Test,other/v1,Test object,repo-other,Source\r\n\
         repo-review,Engagement,audit-a,Audit ID,audit-a,Source\r\n\
         repo-review,Engagement,audit-a,Evidence window start (UTC),2026-01-01T00:00:00.000Z,Source\r\n\
         repo-review,Engagement,audit-a,Evidence window end (UTC),2026-12-20T00:00:00.000Z,Source\r\n\
         repo-review,Control,EX-03,Control,\"Change review, GitHub\",Catalog\r\n\
         repo-review,Test,review/v1,Test object,repo-review,Source\r\n\
         repo-review,Population,Repositories,Source families,github.repository,Source\r\n\
         repo-review,Population,Repositories,Record kind,github.code.repository,Source\r\n",
    );
    let mut add = |field: &str, value: &str| {
        rows.push_str(&format!("repo-review,Witness comparison,repo-review,{field},{value},\"Local comparison, signature verified with the supplied key\"\r\n"));
    };
    add("GitHub organization", "example");
    add("Reported observation (UTC)", OBSERVED);
    add("Test records as of (UTC)", "2026-12-14T03:07:39.000Z");
    add("Public key SHA-256 (SPKI)", &key_hash);
    add("Signed file SHA-256", &sha256(&fs::read(&census).unwrap()));
    add("Members SHA-256", &sha256(MEMBERS.as_bytes()));
    add("Test repositories SHA-256", &sha256(list.as_bytes()));
    add("Listing finished", if finished { "Yes" } else { "No" });
    add("Visibility", visibility);
    add("Witness repositories", "2");
    add("Test repositories", "2");
    add("Matched by owner/name", if different { "1" } else { "2" });
    add("Scope", "Point in time");
    if different {
        add("Only in Witness", "example/bravo");
        add("Only in the test", "example/charlie");
    }
    Example {
        dir,
        census,
        manifest: r#"{"auditId":"audit-a","files":[]}"#,
        rows,
        list: list.into(),
    }
}

pub(crate) fn key() -> Key {
    Key::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[5; 32]))
}

impl Example {
    pub(crate) fn zip(&self, method: CompressionMethod, edit: impl FnOnce(&mut String)) {
        self.write_zip(method, edit, INDEX, None);
    }

    pub(crate) fn write_zip(
        &self,
        method: CompressionMethod,
        edit: impl FnOnce(&mut String),
        index: &str,
        proof: Option<&str>,
    ) {
        let mut file =
            ZipWriter::new(fs::File::create(self.dir.path().join("control.zip")).unwrap());
        let options = SimpleFileOptions::default().compression_method(method);
        file.add_directory("evidence/", options).unwrap();
        let mut sums = String::new();
        for (name, contents) in [
            ("evidence/note.txt", "private attachment"),
            ("manifest.json", self.manifest),
            ("control-index.json", index),
            ("workpaper.csv", self.rows.as_str()),
            ("test-repositories.txt", self.list.as_str()),
        ]
        .into_iter()
        .chain(proof.map(|receipt| ("test-repositories.assurance.json", receipt)))
        {
            file.start_file(name, options).unwrap();
            file.write_all(contents.as_bytes()).unwrap();
            sums.push_str(&format!("{}  {name}\n", sha256(contents.as_bytes())));
        }
        edit(&mut sums);
        file.start_file("WORKPAPER-SHA256SUMS", options).unwrap();
        file.write_all(sums.as_bytes()).unwrap();
        file.finish().unwrap();
    }

    pub(crate) fn run(&self) -> Command {
        let mut cmd = crate::support::witness();
        cmd.current_dir(self.dir.path()).args([
            "reconcile",
            "--census",
            "evidence",
            "--workpaper",
            "control.zip",
        ]);
        cmd
    }

    pub(crate) fn replay(&self, code: i32) -> String {
        let out = self
            .run()
            .args(["--public-key", "public-key.txt"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code), "{out:?}");
        if code == 2 {
            assert!(out.stdout.is_empty(), "{out:?}");
            String::from_utf8(out.stderr).unwrap()
        } else {
            String::from_utf8(out.stdout).unwrap()
        }
    }
}
