use super::{
    ArchivedPolicy, Json, Plan, QueryResult, Result, Value, number, profiles,
    schema::{Meta, Source},
    text,
};
use solen_core::channel::ChannelKind;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

struct Conversation {
    source: String,
    id: String,
    active: i64,
    title: String,
    channel: ChannelKind,
    account: Option<String>,
    instance: Option<String>,
}
use sha2::{Digest, Sha256};
use std::io::{Read, Seek, SeekFrom, Write};

pub(super) struct Messages {
    file: Option<std::fs::File>,
    ordered: Vec<(String, Message)>,
}
struct Body {
    len: usize,
    hash: [u8; 32],
    offset: u64,
    bytes: usize,
}
impl Messages {
    pub(super) fn new(mode: super::MigrationMode) -> Result<Self> {
        // Anonymous file is removed on close, including cancellation and failed publication.
        let file = (mode == super::MigrationMode::Apply)
            .then(tempfile::tempfile)
            .transpose()?;
        Ok(Self {
            file,
            ordered: Vec::new(),
        })
    }
    fn save(&mut self, content: String, sender: String, name: String) -> Result<Body> {
        let mut body = Body {
            len: content.len(),
            hash: Sha256::digest(content.as_bytes()).into(),
            offset: 0,
            bytes: 0,
        };
        if let Some(file) = &mut self.file {
            let bytes = serde_json::to_vec(&(sender, name, content))
                .map_err(|_err| super::Error::Target)?;
            body.offset = file.stream_position()?;
            body.bytes = bytes.len();
            file.write_all(&bytes)?;
        }
        Ok(body)
    }
    pub(super) fn batches(&mut self) -> impl Iterator<Item = Result<Vec<Vec<Value>>>> + '_ {
        self.ordered.chunks(128).map(|chunk| {
            let file = self.file.as_mut().ok_or(super::Error::Target)?;
            chunk
                .iter()
                .map(|(key, m)| {
                    file.seek(SeekFrom::Start(m.body.offset))?;
                    let mut bytes = vec![0; m.body.bytes];
                    file.read_exact(&mut bytes)?;
                    let (sender, name, content): (String, String, String) =
                        serde_json::from_slice(&bytes).map_err(|_err| super::Error::Target)?;
                    Ok(vec![
                        key.clone().into(),
                        Value::String(m.mid.clone()),
                        sender.into(),
                        name.into(),
                        m.role.into(),
                        content.into(),
                        i64::from(m.role == "assistant").into(),
                        m.at.into(),
                    ])
                })
                .collect()
        })
    }
}

struct Message {
    source: String,
    seq: i64,
    at: i64,
    role: &'static str,
    body: Body,
    mid: Option<String>,
}
impl Message {
    fn order(&self, key: &str) -> (i64, bool, &str, i64) {
        (self.at, self.source != key, &self.source, self.seq)
    }
    fn winner(&self, key: &str) -> (bool, bool, Reverse<usize>, Reverse<i64>, &str, i64) {
        (
            self.source != key,
            self.role != "assistant",
            Reverse(self.body.len),
            Reverse(self.at),
            &self.source,
            self.seq,
        )
    }
    fn decode(
        row: &QueryResult,
        source: String,
        members: &BTreeMap<String, String>,
        messages: &mut Messages,
    ) -> Result<Self> {
        let role = match text(row, "role")?.to_ascii_lowercase().as_str() {
            "self" | "assistant" => "assistant",
            "system" => "system",
            _ => "user",
        };
        let sender = row.try_get::<Option<i64>>("", "sender_id")?.map_or_else(
            || {
                if role == "assistant" {
                    "self"
                } else {
                    "unknown"
                }
                .into()
            },
            |v| v.to_string(),
        );
        let name = row
            .try_get::<Option<String>>("", "sender_name")?
            .filter(|s| !s.trim().is_empty())
            .or_else(|| members.get(&sender).cloned())
            .unwrap_or_else(|| {
                if role == "assistant" {
                    "Solen"
                } else {
                    "unknown"
                }
                .into()
            });
        let mid = row
            .try_get::<Option<i64>>("", "qq_message_id")?
            .filter(|n| *n != 0)
            .map(|v| v.to_string());
        let mut content = text(row, "text")?;
        if let Some(images) = row.try_get::<Option<String>>("", "images")?
            && let Ok(Json::Array(items)) = serde_json::from_str(&images)
            && !items.is_empty()
            && !["[legacy_image_refs:", "[图片", "[image", "[CQ:image"]
                .iter()
                .any(|tag| content.contains(tag))
        {
            use std::fmt::Write;
            write!(&mut content, "\n[legacy_image_refs: {}]", items.len())
                .map_err(|_err| super::Error::CorruptSourceDatabase)?;
        }
        Ok(Self {
            source,
            seq: number(row, "seq")?,
            at: number(row, "time_unix")?,
            role,
            body: messages.save(content, sender, name)?,
            mid,
        })
    }
}
#[derive(Default)]
struct History {
    excluded: BTreeSet<String>,
    without_id: Vec<Message>,
    groups: BTreeMap<String, Vec<Message>>,
    selected: BTreeMap<String, Message>,
}
impl History {
    fn resolve(&mut self, key: &str, plan: &mut Plan) {
        let mut conflicts = 0u64;
        for (id, mut group) in std::mem::take(&mut self.groups) {
            // A tombstone applies to the canonical conversation, not just one spelling.
            if self.excluded.contains(&id) {
                for _ in group {
                    plan.skip("messages", "blocked_alias_messages");
                }
                continue;
            }
            group.sort_by(|a, b| a.order(key).cmp(&b.order(key)));
            let Some(first) = group.first() else { continue };
            let n = group.len().saturating_sub(1) as u64;
            let winner = if group
                .iter()
                .all(|m| m.role == first.role && m.body.hash == first.body.hash && m.at == first.at)
            {
                let stats = plan.stats("messages");
                stats.deduplicated_rows = stats.deduplicated_rows.saturating_add(n);
                group.into_iter().next()
            } else {
                conflicts = conflicts.saturating_add(n);
                group
                    .into_iter()
                    .min_by(|a, b| a.winner(key).cmp(&b.winner(key)))
            };
            if let Some(row) = winner {
                self.selected.insert(id, row);
            }
        }
        if conflicts > 0 {
            let stats = plan.stats("messages");
            stats.conflict_resolved_rows = stats.conflict_resolved_rows.saturating_add(conflicts);
            plan.warn("message_platform_id_conflict", key, conflicts);
        }
    }
    fn emit(self, key: &str, plan: &mut Plan) {
        let mut all = self.without_id;
        all.extend(self.selected.into_values());
        all.sort_by(|a, b| a.order(key).cmp(&b.order(key)));
        let stats = plan.stats("messages");
        stats.migrated_rows = stats.migrated_rows.saturating_add(all.len() as u64);
        if plan.messages.file.is_some() {
            plan.messages
                .ordered
                .extend(all.into_iter().map(|m| (key.to_owned(), m)));
        }
    }
}
async fn conversations(
    source: &Source<'_>,
    meta: &Meta,
    plan: &mut Plan,
) -> Result<BTreeMap<String, History>> {
    let mut groups = BTreeMap::<String, Vec<Conversation>>::new();
    for row in source
        .rows(
            "conversations",
            "id,source_key,name,last_time_unix,updated_unix ORDER BY id",
        )
        .await?
    {
        let id = text(&row, "id")?;
        let raw = row
            .try_get::<Option<String>>("", "source_key")?
            .unwrap_or_else(|| format!("local:{id}"));
        let Some(scope) = plan.scope(&raw) else {
            continue;
        };
        let active = number(&row, "last_time_unix")?
            .max(number(&row, "updated_unix")?)
            .max(0);
        let title = text(&row, "name")?
            .chars()
            .filter(|c| !c.is_control())
            .take(128)
            .collect();
        groups
            .entry(scope.key.as_str().into())
            .or_default()
            .push(Conversation {
                source: raw,
                id,
                active,
                title,
                channel: scope.channel,
                account: scope.account,
                instance: scope.instance,
            });
    }
    let mut pacing = profiles::convert(meta, plan, |scope| {
        groups.get(scope.key.as_str()).is_some_and(|rows| {
            rows.iter().all(|row| {
                row.account
                    .as_ref()
                    .zip(scope.account.as_ref())
                    .is_none_or(|(a, b)| a == b)
                    && row
                        .instance
                        .as_ref()
                        .zip(scope.instance.as_ref())
                        .is_none_or(|(a, b)| a == b)
            })
        })
    })?;
    let mut histories = BTreeMap::new();
    for (key, mut group) in groups {
        group.sort_by_key(|row| {
            (
                Reverse(row.active),
                row.source != key,
                row.source.clone(),
                row.id.clone(),
            )
        });
        let Some(first) = group.first() else { continue };
        if group.len() > 1 {
            let n = group.len() as u64;
            let stats = plan.stats("conversations");
            stats.conflict_resolved_rows = stats
                .conflict_resolved_rows
                .saturating_add(n.saturating_sub(1));
            plan.warn("conversation_key_merged", &key, n);
        }
        let title = group
            .iter()
            .find(|v| !v.title.trim().is_empty())
            .map_or(&key, |v| &v.title);
        plan.insert(
            "conversations",
            vec![
                key.clone().into(),
                first.channel.as_str().into(),
                title.clone().into(),
                first.active.into(),
                Value::String(pacing.remove(&key)),
            ],
        );
        histories.insert(key, History::default());
    }
    Ok(histories)
}
async fn own(
    source: &Source<'_>,
    histories: &mut BTreeMap<String, History>,
    plan: &mut Plan,
) -> Result<()> {
    let mut offset = 0;
    loop {
        let scoped = source.scoped_page(offset).await?;
        if scoped.is_empty() {
            break;
        }
        offset = offset.saturating_add(scoped.len() as u64);
        for row in scoped {
            let raw = text(&row, "conversation_key")?;
            let id = text(&row, "native_message_id")?;
            let Some(history) = plan
                .scope(&raw)
                .and_then(|s| histories.get_mut(s.key.as_str()))
                .filter(|_| !id.trim().is_empty())
            else {
                plan.count("skipped_orphan_own_messages");
                continue;
            };
            let id = id
                .trim()
                .parse::<i64>()
                .ok()
                .filter(|n| *n != 0)
                .map_or(id, |n| n.to_string());
            if history.excluded.contains(&id) {
                plan.count("blocked_scoped_own_messages");
            } else if let Some(m) = history.selected.get_mut(&id) {
                m.role = "assistant";
            } else {
                plan.count("inserted_scoped_own_messages");
                history.selected.insert(
                    id.clone(),
                    Message {
                        source: raw,
                        seq: i64::MAX,
                        at: number(&row, "at_unix")?,
                        role: "assistant",
                        body: plan.messages.save(
                            text(&row, "text")?,
                            "self".into(),
                            "Solen".into(),
                        )?,
                        mid: Some(id),
                    },
                );
            }
        }
    }
    let mut index = BTreeMap::<&str, Option<&mut Message>>::new();
    for (key, history) in histories {
        if plan
            .scope(key)
            .is_none_or(|s| s.channel != ChannelKind::QqPrivate)
        {
            continue;
        }
        for (mid, m) in &mut history.selected {
            index
                .entry(mid)
                .and_modify(|p| *p = None)
                .or_insert(Some(m));
        }
    }
    for row in source
        .rows("own_messages", "message_id ORDER BY message_id")
        .await?
    {
        let id = number(&row, "message_id")?.to_string();
        if let Some(Some(m)) = index.get_mut(id.as_str()) {
            m.role = "assistant";
        } else {
            plan.count("skipped_ambiguous_own_messages");
        }
    }
    Ok(())
}
pub(super) async fn convert(
    source: &Source<'_>,
    meta: &Meta,
    archived: ArchivedPolicy,
    plan: &mut Plan,
) -> Result<()> {
    let mut histories = conversations(source, meta, plan).await?;
    let mut members = BTreeMap::new();
    for row in source.rows("members", "uid,name").await? {
        let name = text(&row, "name")?;
        if !name.trim().is_empty() {
            members.insert(text(&row, "uid")?, name);
        }
    }
    source.check_message_keys().await?;
    let mut after = None;
    loop {
        let messages = source.message_page(after.take()).await?;
        let Some(last) = messages.last() else { break };
        after = Some((text(last, "source_key")?, number(last, "seq")?));
        let mut keys = Vec::new();
        for row in messages {
            let raw = text(&row, "source_key")?;
            let history = plan
                .scope(&raw)
                .and_then(|s| histories.get_mut(s.key.as_str()));
            let reason = if number(&row, "recalled")? != 0 {
                "skipped_recalled"
            } else if archived == ArchivedPolicy::ExcludeArchived && number(&row, "archived")? != 0
            {
                "skipped_archived"
            } else if history.is_some() {
                keys.push((raw, number(&row, "seq")?));
                continue;
            } else {
                "skipped_orphan_messages"
            };
            // Independent caches can outlive recall/archive flags on the primary row.
            if let Some(h) = history
                && let Some(id) = row
                    .try_get::<Option<i64>>("", "qq_message_id")?
                    .filter(|id| *id != 0)
            {
                h.excluded.insert(id.to_string());
            }
            plan.skip("messages", reason);
        }
        for row in source.bodies(keys).await? {
            let raw = text(&row, "source_key")?;
            let scope =
                super::normalize_legacy_scope(&raw).ok_or(super::Error::CorruptSourceDatabase)?;
            let h = histories
                .get_mut(scope.key.as_str())
                .ok_or(super::Error::CorruptSourceDatabase)?;
            let m = Message::decode(&row, raw, &members, &mut plan.messages)?;
            if let Some(id) = &m.mid {
                h.groups.entry(id.clone()).or_default().push(m);
            } else {
                h.without_id.push(m);
            }
        }
    }
    for (key, h) in &mut histories {
        h.resolve(key, plan);
    }
    own(source, &mut histories, plan).await?;
    for (key, h) in histories {
        h.emit(&key, plan);
    }
    Ok(())
}
