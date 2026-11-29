use super::*;
use std::os::unix::fs::symlink;

const ALICE: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const OTHER: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        let template = env::temp_dir().join("voff-enrollment.XXXXXXXXXXXX");
        let mut bytes = CString::new(template.as_os_str().as_bytes())
            .unwrap()
            .into_bytes_with_nul();
        assert!(!unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) }.is_null());
        Self(Path::new(OsStr::from_bytes(&bytes[..bytes.len() - 1])).to_owned())
    }

    fn queue(&self) -> Queue {
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        Queue::open(self.0.clone(), uid, gid).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn enrollment_intake_requires_a_valid_name_and_exact_canonical_key() {
    let key = format!("ssh-ed25519 {ALICE}\n");
    assert_eq!(enrollment_blob("alice", &key).unwrap(), ALICE);
    assert!(enrollment_blob("alice\nadmin", &key).is_err());
    for key in [
        format!("ssh-ed25519 {ALICE} comment\n"),
        format!("ssh-ed25519 {ALICE}"),
        format!("ssh-ed25519 {ALICE}\nssh-ed25519 {OTHER}\n"),
        format!("ssh-ed25519 {ALICE}=\n"),
        format!("restrict ssh-ed25519 {ALICE}\n"),
    ] {
        assert!(enrollment_blob("alice", &key).is_err(), "{key}");
    }
}

#[test]
fn queue_deduplicates_exact_requests_and_disposes_only_the_selected_instance() {
    let fixture = Fixture::new();
    let queue = fixture.queue();
    assert!(queue.read().unwrap().requests.is_empty());
    assert_eq!(record(&queue, "alice", ALICE).unwrap(), fingerprint(ALICE));
    record(&queue, "alice", ALICE).unwrap();
    record(&queue, "alice", OTHER).unwrap();
    record(&queue, "other", OTHER).unwrap();
    let mut inbox = queue.read().unwrap();
    assert_eq!(inbox.requests.len(), 3);
    let selected = inbox
        .select(Some(("alice", &fingerprint(OTHER))), |_| {
            panic!("unexpected menu")
        })
        .unwrap()
        .unwrap();
    assert_eq!(selected.grant(None).key.as_deref(), Some(OTHER));
    assert_eq!(selected.name, "alice");
    inbox.remove(&selected).unwrap();
    queue.publish(&inbox).unwrap();
    assert_eq!(queue.read().unwrap().requests, inbox.requests);

    record(&queue, "alice", OTHER).unwrap();
    let mut inbox = queue.read().unwrap();
    assert!(inbox.remove(&selected).is_err());
    assert_eq!(inbox.requests.len(), 3);
    assert_eq!(inbox.requests[0].blob, ALICE);
    assert_eq!(inbox.requests[1].name, "other");
    assert_eq!(inbox.requests[2].blob, OTHER);
}

#[test]
fn queue_bounds_new_requests_and_rejects_bad_records_on_read() {
    let mut inbox = Inbox::parse("next 1\n").unwrap();
    for index in 0..MAX_REQUESTS {
        assert!(inbox.insert(&format!("submitter-{index}"), ALICE).unwrap());
    }
    assert!(!inbox.insert("submitter-0", ALICE).unwrap());
    assert!(inbox.insert("overflow", ALICE).is_err());
    assert_eq!(
        Inbox::parse(&inbox.render()).unwrap().requests.len(),
        MAX_REQUESTS
    );
    for contents in [
        format!("next 2\n1 invalid/name {ALICE}\n"),
        "next 2\n1 alice invalid-key\n".to_owned(),
        format!("next 2\n1 alice {ALICE}"),
        format!("next 2\n2 alice {ALICE}\n"),
        format!("next 3\n1 alice {ALICE}\n2 alice {ALICE}\n"),
        format!("next 3\n2 alice {ALICE}\n1 alice {OTHER}\n"),
    ] {
        assert!(Inbox::parse(&contents).is_err(), "{contents}");
    }
}

#[test]
fn queue_rejects_unsafe_files_and_approval_never_waits_on_the_ingress_lock() {
    let fixture = Fixture::new();
    let queue = fixture.queue();
    record(&queue, "alice", ALICE).unwrap();
    let lock = queue.lock().unwrap();
    let error = queue.lock_for_approval().unwrap_err();
    assert!(error.contains("busy"), "{error}");
    drop(lock);
    assert!(queue.lock_for_approval().is_ok());

    let inbox = fixture.0.join(PENDING);
    let original = fs::read(&inbox).unwrap();
    fs::write(&inbox, vec![b'x'; INBOX_LIMIT as usize + 1]).unwrap();
    assert!(queue.read().err().unwrap().contains("size limit"));
    fs::write(&inbox, original).unwrap();
    fs::set_permissions(&inbox, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(queue.read().is_err());
    fs::set_permissions(&inbox, fs::Permissions::from_mode(0o600)).unwrap();
    let alias = fixture.0.join("alias");
    fs::hard_link(&inbox, &alias).unwrap();
    assert!(queue.read().is_err());
    fs::remove_file(&inbox).unwrap();
    symlink(&alias, &inbox).unwrap();
    assert!(queue.read().is_err());
    assert!(Queue::open(inbox, queue.uid, queue.gid).is_err());
}

#[test]
fn approval_uses_the_confirmed_key_and_checks_for_an_intervening_revocation() {
    let fixture = Fixture::new();
    let queue = fixture.queue();
    let active = fixture.0.join("active");
    fs::create_dir(&active).unwrap();
    let ledger = Ledger {
        directory: &active,
        uid: queue.uid,
        gid: queue.gid,
    };
    ledger.publish("").unwrap();
    record(&queue, "alice", OTHER).unwrap();
    record(&queue, "alice", ALICE).unwrap();
    let auth = format!("publickey ssh-ed25519 {ALICE}\n");
    assert!(super::super::resolve(&ledger.snapshot().unwrap().0, &auth, &now().unwrap()).is_err());

    let mut inbox = queue.read().unwrap();
    let selected = inbox.select(None, |_| Ok(Some(1))).unwrap().unwrap();
    let grant = selected.grant(None);
    inbox.remove(&selected).unwrap();
    apply_plan(&ledger, &grant, &grant.plan(&ledger).unwrap().token).unwrap();
    queue.publish(&inbox).unwrap();
    let (contents, _) = ledger.snapshot().unwrap();
    assert_eq!(
        super::super::resolve(&contents, &auth, &now().unwrap())
            .unwrap()
            .name,
        "alice"
    );
    assert_eq!(queue.read().unwrap().requests[0].blob, OTHER);
    assert!(queue.read().unwrap().requests[0]
        .grant(None)
        .plan(&ledger)
        .is_err());

    let stale = grant.plan(&ledger).unwrap();
    let revoke = Request {
        name: "alice".into(),
        key: None,
        expiry: None,
        llm: None,
    };
    apply_plan(&ledger, &revoke, &revoke.plan(&ledger).unwrap().token).unwrap();
    assert!(apply_plan(&ledger, &grant, &stale.token).is_err());
    assert!(super::super::resolve(&ledger.snapshot().unwrap().0, &auth, &now().unwrap()).is_err());
}
