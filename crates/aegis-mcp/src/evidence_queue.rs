//! Durable leases for the fixed offline evidence verifier. The queue cannot
//! dispatch tools, commands, paths, rules or network targets.
use anyhow::{ensure, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{path::Path, sync::Mutex};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceJob {
    pub protocol_version: u8,
    pub operation: String,
    pub job_id: Uuid,
    pub engagement_id: Uuid,
    pub authorization_sha256: String,
    pub deadline_unix_ms: u64,
}

pub struct EvidenceQueue(Mutex<Connection>);

#[derive(Clone, Copy)]
pub enum EvidenceAccess {
    Operator,
    Worker(Uuid),
}

type Reply = (&'static str, Value);
const BAD: Reply = ("400 Bad Request", Value::Null);
const FORBIDDEN: Reply = ("403 Forbidden", Value::Null);

fn attach_receipt(result: &mut Value, job_id: &str) {
    let mut receipt = Uuid::new_v4().to_string();
    while receipt == job_id {
        receipt = Uuid::new_v4().to_string();
    }
    result["result_id"] = json!(receipt);
}

impl EvidenceQueue {
    pub fn open(path: &Path) -> Result<Self> {
        let mut db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_millis(500))?;
        db.execute_batch(
            "PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS evidence_jobs(
                id TEXT PRIMARY KEY, job TEXT NOT NULL, deadline INTEGER NOT NULL,
                state TEXT NOT NULL, lease TEXT, until_ms INTEGER, result TEXT);",
        )?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let pending = {
            let mut stmt = tx.prepare(
                "SELECT id,result FROM evidence_jobs WHERE state='done'
                 AND json_extract(result,'$.result_id') IS NULL",
            )?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for (id, result) in pending {
            let mut result: Value = serde_json::from_str(&result)?;
            attach_receipt(&mut result, &id);
            tx.execute(
                "UPDATE evidence_jobs SET result=? WHERE id=?",
                params![result.to_string(), id],
            )?;
        }
        tx.commit()?;
        Ok(Self(Mutex::new(db)))
    }

    pub fn dispatch(
        &self,
        access: EvidenceAccess,
        route: &str,
        body: &[u8],
        clock: impl FnOnce() -> Result<i64>,
    ) -> Result<Reply> {
        match (access, route) {
            (EvidenceAccess::Operator, "POST /results") => return Ok(FORBIDDEN),
            (EvidenceAccess::Operator, route) if route.starts_with("GET /jobs/") => {
                return Ok(FORBIDDEN);
            }
            (EvidenceAccess::Worker(_), route)
                if route != "POST /results" && !route.starts_with("GET /jobs/") =>
            {
                return Ok(FORBIDDEN);
            }
            _ => {}
        }
        let mut db = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("database lock failed"))?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = clock()?;
        // Dead leases can be reassigned. Completed, unacknowledged outcomes persist.
        tx.execute(
            "DELETE FROM evidence_jobs WHERE deadline<=? AND state IN ('acked','cancelled')",
            [now],
        )?;
        let expired = {
            let mut stmt = tx.prepare(
                "SELECT id FROM evidence_jobs WHERE deadline<=? AND state IN ('ready','leased')",
            )?;
            let rows = stmt.query_map([now], |r| r.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for id in expired {
            let mut result = json!({"status":"expired"});
            attach_receipt(&mut result, &id);
            tx.execute(
                "UPDATE evidence_jobs SET state='done',result=? WHERE id=?",
                params![result.to_string(), id],
            )?;
        }
        let reply = match route {
            "POST /jobs" => {
                let Ok(job) = serde_json::from_slice::<EvidenceJob>(body) else {
                    return Ok(BAD);
                };
                if job.protocol_version != 1
                    || job.operation != "verify_evidence"
                    || job.job_id.is_nil()
                    || job.engagement_id.is_nil()
                    || job.authorization_sha256.len() != 64
                    || !job
                        .authorization_sha256
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                    || job.deadline_unix_ms <= now as u64
                    || job.deadline_unix_ms > now as u64 + 30_000
                {
                    return Ok(BAD);
                }
                let id = job.job_id.to_string();
                let canonical = serde_json::to_string(&job)?;
                let prior: Option<String> = tx
                    .query_row("SELECT job FROM evidence_jobs WHERE id=?", [&id], |r| {
                        r.get(0)
                    })
                    .optional()?;
                if let Some(prior) = prior {
                    if prior != canonical {
                        return Ok(("409 Conflict", Value::Null));
                    }
                } else {
                    let n: i64 =
                        tx.query_row("SELECT COUNT(*) FROM evidence_jobs", [], |r| r.get(0))?;
                    if n >= 128 {
                        return Ok(("503 Service Unavailable", Value::Null));
                    }
                    tx.execute(
                        "INSERT INTO evidence_jobs(id,job,deadline,state) VALUES(?,?,?,'ready')",
                        params![id, canonical, i64::try_from(job.deadline_unix_ms)?],
                    )?;
                }
                ("200 OK", json!({"queued":true}))
            }
            // A legacy poll has no engagement binding and must never consume evidence work.
            "GET /jobs" => ("204 No Content", Value::Null),
            route if route.starts_with("GET /jobs/") => {
                let Ok(engagement) = Uuid::parse_str(&route["GET /jobs/".len()..]) else {
                    return Ok(BAD);
                };
                if !matches!(access, EvidenceAccess::Worker(bound) if bound == engagement) {
                    return Ok(FORBIDDEN);
                }
                let item: Option<(String, String)> = tx
                    .query_row(
                        "SELECT id,job FROM evidence_jobs
                    WHERE json_extract(job,'$.engagement_id')=?1
                      AND (state='ready' OR (state='leased' AND until_ms<=?2)) ORDER BY rowid LIMIT 1",
                        params![engagement.to_string(),now],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;
                if let Some((id, job)) = item {
                    let lease = Uuid::new_v4().to_string();
                    tx.execute(
                        "UPDATE evidence_jobs SET state='leased',lease=?,until_ms=? WHERE id=?",
                        params![lease, now + 3000, id],
                    )?;
                    let mut job: Value = serde_json::from_str(&job)?;
                    job["lease_id"] = json!(lease);
                    ("200 OK", job)
                } else {
                    ("204 No Content", Value::Null)
                }
            }
            "POST /jobs/cancel" => {
                let Ok(id) = serde_json::from_slice::<Uuid>(body) else {
                    return Ok(BAD);
                };
                let n=tx.execute("UPDATE evidence_jobs SET state='cancelled' WHERE id=? AND state IN ('ready','leased')",[id.to_string()])?;
                ("200 OK", json!({"cancelled":n}))
            }
            "POST /results" => {
                let Ok(data) = serde_json::from_slice::<Value>(body) else {
                    return Ok(BAD);
                };
                let parse_id = |s: &str| data[s].as_str().and_then(|v| Uuid::parse_str(v).ok());
                let (Some(id), Some(lease), Some(result_id)) = (
                    parse_id("job_id"),
                    parse_id("lease_id"),
                    parse_id("result_id"),
                ) else {
                    return Ok(BAD);
                };
                if result_id != id {
                    return Ok(BAD);
                }
                let EvidenceAccess::Worker(engagement) = access else {
                    return Ok(FORBIDDEN);
                };
                if parse_id("engagement_id") != Some(engagement) {
                    return Ok(FORBIDDEN);
                }
                let record: Option<(String, Option<String>, Option<i64>, String)> = tx
                    .query_row(
                        "SELECT state,lease,until_ms,job FROM evidence_jobs WHERE id=?",
                        [id.to_string()],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                    )
                    .optional()?;
                let job = record
                    .as_ref()
                    .map(|(_, _, _, job)| serde_json::from_str::<EvidenceJob>(job))
                    .transpose()?;
                if job
                    .as_ref()
                    .is_some_and(|job| job.engagement_id != engagement)
                {
                    return Ok(FORBIDDEN);
                }
                let receipt = json!({"stored":false,"discarded":true,"job_id":id,"lease_id":lease});
                match (record, job) {
                    (Some((state, owner, until, _)), Some(job))
                        if owner == Some(lease.to_string())
                            && state == "leased"
                            && until.is_some_and(|t| t > now) =>
                    {
                        let mut result = match data["status"].as_str() {
                            Some("integrity_checked")
                                if data["authorization_sha256"] == job.authorization_sha256
                                    && data["manifest_sha256"].as_str().is_some_and(|s| {
                                        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
                                    }) =>
                            {
                                json!({"status":"integrity_checked","engagement_id":job.engagement_id,"manifest_sha256":data["manifest_sha256"],"authorization_sha256":job.authorization_sha256})
                            }
                            Some("error") => {
                                json!({"status":"rejected","engagement_id":job.engagement_id})
                            }
                            _ => return Ok(BAD),
                        };
                        attach_receipt(&mut result, &id.to_string());
                        tx.execute(
                            "UPDATE evidence_jobs SET result=?,state='done' WHERE id=?",
                            params![result.to_string(), id.to_string()],
                        )?;
                        ("200 OK", json!({"stored":true}))
                    }
                    // Terminal disposition also releases a worker retry after ack or cancellation.
                    _ => ("200 OK", receipt),
                }
            }
            "GET /results" | "GET /results/list" => {
                let mut q = tx.prepare(
                    "SELECT id,result FROM evidence_jobs WHERE state='done' ORDER BY rowid",
                )?;
                let mut rows = q.query([])?;
                let mut values = Vec::new();
                while let Some(row) = rows.next()? {
                    let mut value: Value = serde_json::from_str(&row.get::<_, String>(1)?)?;
                    value["job_id"] = json!(row.get::<_, String>(0)?);
                    values.push(value);
                }
                ("200 OK", json!(values))
            }
            "POST /results/ack" => {
                let Ok(ids) = serde_json::from_slice::<Vec<Uuid>>(body) else {
                    return Ok(BAD);
                };
                if ids.len() > 128 {
                    return Ok(BAD);
                }
                let mut n = 0;
                for id in ids {
                    n += tx.execute(
                        "UPDATE evidence_jobs SET state='acked',result=NULL
                         WHERE state='done' AND json_extract(result,'$.result_id')=?",
                        [id.to_string()],
                    )?;
                }
                ("200 OK", json!({"acknowledged":n}))
            }
            _ => ("404 Not Found", Value::Null),
        };
        tx.commit()?;
        Ok(reply)
    }
}

pub fn now_ms() -> Result<i64> {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis();
    ensure!(millis < i64::MAX as u128, "clock outside supported range");
    Ok(millis as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn job() -> Value {
        json!({"job_id":Uuid::new_v4(),"engagement_id":Uuid::new_v4(),"operation":"verify_evidence","protocol_version":1,"deadline_unix_ms":12000,"authorization_sha256":"c".repeat(64)})
    }
    fn send(queue: &EvidenceQueue, route: &str, body: &Value, t: i64) -> Reply {
        let worker = route.strip_prefix("GET /jobs/").or_else(|| {
            (route == "POST /results").then(|| body["engagement_id"].as_str().unwrap())
        });
        let access = worker.map_or(EvidenceAccess::Operator, |id| {
            EvidenceAccess::Worker(Uuid::parse_str(id).unwrap())
        });
        queue
            .dispatch(access, route, &serde_json::to_vec(body).unwrap(), || Ok(t))
            .unwrap()
    }
    fn fetch(q: &EvidenceQueue, j: &Value, t: i64) -> Reply {
        send(
            q,
            &format!("GET /jobs/{}", j["engagement_id"].as_str().unwrap()),
            &Value::Null,
            t,
        )
    }
    fn outcome(job: &Value) -> Value {
        json!({"job_id":job["job_id"],"lease_id":job["lease_id"],"result_id":job["job_id"],"engagement_id":job["engagement_id"],"status":"integrity_checked","manifest_sha256":"a".repeat(64),"authorization_sha256":job["authorization_sha256"]})
    }
    #[test]
    fn crash_recovery_rejects_stale_lease_and_persists_ack() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queue.sqlite");
        let j = job();
        let open = || EvidenceQueue::open(&path).unwrap();
        let q = open();
        for _ in 0..2 {
            assert_eq!(send(&q, "POST /jobs", &j, 0).0, "200 OK");
        }
        let first = fetch(&q, &j, 1).1;
        drop(q);
        let q = open();
        assert_eq!(fetch(&q, &j, 2).0, "204 No Content");
        let retry = fetch(&q, &j, 3002).1;
        assert_ne!(first["lease_id"], retry["lease_id"]);
        assert_eq!(
            send(&q, "POST /results", &outcome(&first), 3003).1["discarded"],
            true
        );
        assert_eq!(
            send(&q, "POST /results", &outcome(&retry), 3003).1["stored"],
            true
        );
        let pending = send(&open(), "GET /results", &Value::Null, 3004).1;
        assert_eq!(pending.as_array().unwrap().len(), 1);
        assert_eq!(pending[0]["job_id"], j["job_id"]);
        assert_ne!(pending[0]["result_id"], j["job_id"]);
        let ids = json!([pending[0]["result_id"]]);
        assert_eq!(
            send(&q, "POST /results/ack", &ids, 3005).1["acknowledged"],
            1
        );
        assert_eq!(
            send(&open(), "POST /results/ack", &ids, 3006).1["acknowledged"],
            0
        );
        assert_eq!(
            send(&q, "POST /results", &outcome(&retry), 3007).1["discarded"],
            true
        );
        assert_eq!(send(&q, "GET /results", &Value::Null, 3008).1, json!([]));
    }
    #[test]
    fn stale_ack_cannot_remove_a_new_result_for_a_reused_job_id() {
        let q = EvidenceQueue::open(Path::new(":memory:")).unwrap();
        let mut j = job();
        assert_eq!(send(&q, "POST /jobs", &j, 0).0, "200 OK");
        let lease = fetch(&q, &j, 1).1;
        assert_eq!(
            send(&q, "POST /results", &outcome(&lease), 2).1["stored"],
            true
        );
        let first = send(&q, "GET /results", &Value::Null, 3).1;
        let ack = json!([first[0]["result_id"]]);
        assert_eq!(send(&q, "POST /results/ack", &ack, 4).1["acknowledged"], 1);

        j["deadline_unix_ms"] = json!(24_000);
        assert_eq!(send(&q, "POST /jobs", &j, 12_001).0, "200 OK");
        let lease = fetch(&q, &j, 12_002).1;
        assert_eq!(
            send(&q, "POST /results", &outcome(&lease), 12_003).1["stored"],
            true
        );
        assert_eq!(
            send(&q, "POST /results/ack", &ack, 12_004).1["acknowledged"],
            0
        );
        let next = send(&q, "GET /results", &Value::Null, 12_005).1;
        assert_eq!(next[0]["job_id"], j["job_id"]);
        assert_ne!(next[0]["result_id"], first[0]["result_id"]);
        assert_eq!(
            send(
                &q,
                "POST /results/ack",
                &json!([next[0]["result_id"]]),
                12_006
            )
            .1["acknowledged"],
            1
        );
    }
    #[test]
    fn cancellation_and_deadline_win_over_late_outcome() {
        for cancel in [true, false] {
            let q = EvidenceQueue::open(Path::new(":memory:")).unwrap();
            let j = job();
            assert_eq!(send(&q, "POST /jobs", &j, 1).0, "200 OK");
            let lease = fetch(&q, &j, 2).1;
            if cancel {
                assert_eq!(
                    send(&q, "POST /jobs/cancel", &j["job_id"], 3).1["cancelled"],
                    1
                );
            }
            let t = if cancel { 5 } else { 12001 };
            assert_eq!(
                send(&q, "POST /results", &outcome(&lease), t).1["discarded"],
                true
            );
            let list = send(&q, "GET /results", &Value::Null, t).1;
            if cancel {
                assert_eq!(list, json!([]));
            } else {
                assert_eq!(list[0]["status"], "expired");
            }
        }
    }
    #[test]
    fn malformed_unauthorized_and_conflicting_messages_do_not_replace_jobs() {
        let q = EvidenceQueue::open(Path::new(":memory:")).unwrap();
        let j = job();
        for (key, bad) in [
            ("operation", json!("shell")),
            ("tool", json!("other")),
            ("protocol_version", json!(0)),
            ("job_id", json!("bad")),
            ("deadline_unix_ms", json!(0)),
            ("authorization_sha256", json!("bad")),
        ] {
            let mut v = j.clone();
            v[key] = bad;
            assert_eq!(send(&q, "POST /jobs", &v, 1).0, "400 Bad Request");
        }
        assert_eq!(fetch(&q, &j, 2).0, "204 No Content");
        assert_eq!(send(&q, "POST /jobs", &j, 2).0, "200 OK");
        let mut changed = j.clone();
        changed["engagement_id"] = json!(Uuid::new_v4());
        assert_eq!(send(&q, "POST /jobs", &changed, 3).0, "409 Conflict");
        let lease = fetch(&q, &j, 4).1;
        assert_eq!(lease["engagement_id"], j["engagement_id"]);
    }
    #[test]
    fn engagements_cannot_consume_each_others_leases() {
        let q = EvidenceQueue::open(Path::new(":memory:")).unwrap();
        let a = job();
        let b = job();
        for j in [&a, &b] {
            assert_eq!(send(&q, "POST /jobs", j, 1).0, "200 OK");
        }
        assert_eq!(send(&q, "GET /jobs", &Value::Null, 2).0, "204 No Content");
        assert_eq!(fetch(&q, &b, 2).1["job_id"], b["job_id"]);
        assert_eq!(fetch(&q, &b, 3).0, "204 No Content");
        assert_eq!(fetch(&q, &a, 3).1["job_id"], a["job_id"]);
    }
    #[test]
    fn concurrent_cancel_and_complete_have_one_terminal_outcome() {
        use std::sync::{Arc, Barrier};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("race.sqlite");
        let q = EvidenceQueue::open(&path).unwrap();
        let j = job();
        send(&q, "POST /jobs", &j, 0);
        let lease = fetch(&q, &j, 1).1;
        let gate = Arc::new(Barrier::new(2));
        let threads = [
            ("POST /jobs/cancel", j["job_id"].clone()),
            ("POST /results", outcome(&lease)),
        ]
        .map(|(route, v)| {
            let db = EvidenceQueue::open(&path).unwrap();
            let barrier = gate.clone();
            std::thread::spawn(move || {
                barrier.wait();
                send(&db, route, &v, 2).1
            })
        });
        let [cancel, result] = threads.map(|t| t.join().unwrap());
        let won = cancel["cancelled"] == 1;
        assert_eq!(result["stored"], !won);
        assert_eq!(
            send(&q, "GET /results", &Value::Null, 3)
                .1
                .as_array()
                .unwrap()
                .len(),
            usize::from(!won)
        );
    }
    #[test]
    fn contention_cannot_commit_a_result_after_its_deadline() {
        use std::sync::atomic::{AtomicI64, Ordering};
        use std::time::{Duration, Instant};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queue.sqlite");
        let q = EvidenceQueue::open(&path).unwrap();
        q.0.lock()
            .unwrap()
            .busy_timeout(Duration::from_secs(5))
            .unwrap();
        let mut j = job();
        j["deadline_unix_ms"] = json!(2_000);
        assert_eq!(send(&q, "POST /jobs", &j, 0).0, "200 OK");
        let lease = fetch(&q, &j, 1).1;
        let payload = serde_json::to_vec(&outcome(&lease)).unwrap();
        let engagement = Uuid::parse_str(j["engagement_id"].as_str().unwrap()).unwrap();
        let now = AtomicI64::new(1_000);
        let mut blocker = Connection::open(&path).unwrap();
        let held = blocker
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .unwrap();
        let reply = std::thread::scope(|s| {
            let worker = s.spawn(|| {
                q.dispatch(
                    EvidenceAccess::Worker(engagement),
                    "POST /results",
                    &payload,
                    || Ok(now.load(Ordering::SeqCst)),
                )
                .unwrap()
            });
            let limit = Instant::now() + Duration::from_secs(2);
            while q.0.try_lock().is_ok() {
                assert!(
                    Instant::now() < limit,
                    "worker did not reach the database lock"
                );
                std::thread::yield_now();
            }
            now.store(4_000, Ordering::SeqCst);
            held.commit().unwrap();
            worker.join().unwrap()
        });
        assert_eq!(reply.1["discarded"], true);
        let pending = send(&q, "GET /results", &Value::Null, 4_000).1;
        assert_eq!(pending.as_array().unwrap().len(), 1);
        assert_eq!(pending[0]["status"], "expired");
    }

    #[test]
    fn storage_failure_rolls_back_the_result() {
        let q = EvidenceQueue::open(Path::new(":memory:")).unwrap();
        let j = job();
        send(&q, "POST /jobs", &j, 0);
        let lease = fetch(&q, &j, 1).1;
        q.0.lock().unwrap().execute_batch("CREATE TRIGGER fault BEFORE UPDATE OF result ON evidence_jobs BEGIN SELECT RAISE(ABORT,'disk failure'); END;").unwrap();
        assert!(q
            .dispatch(
                EvidenceAccess::Worker(
                    Uuid::parse_str(j["engagement_id"].as_str().unwrap()).unwrap()
                ),
                "POST /results",
                &serde_json::to_vec(&outcome(&lease)).unwrap(),
                || Ok(2)
            )
            .is_err());
        q.0.lock()
            .unwrap()
            .execute_batch("DROP TRIGGER fault")
            .unwrap();
        assert_eq!(send(&q, "GET /results", &Value::Null, 3).1, json!([]));
        assert_eq!(
            send(&q, "POST /results", &outcome(&lease), 4).1["stored"],
            true
        );
    }
}
