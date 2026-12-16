PRAGMA user_version=20;
CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE settings(id INTEGER PRIMARY KEY,json TEXT,updated_unix INTEGER);
CREATE TABLE secrets(name TEXT PRIMARY KEY,value TEXT,updated_unix INTEGER);
CREATE TABLE model_providers(id TEXT PRIMARY KEY,priority INTEGER,base_url TEXT,model_name TEXT,secret_key_ref TEXT,protocol INTEGER,is_enabled INTEGER,options TEXT);
CREATE TABLE conversations(id TEXT PRIMARY KEY,source_key TEXT UNIQUE,name TEXT,last_time_unix INTEGER,updated_unix INTEGER,next_seq INTEGER DEFAULT 0);
CREATE TABLE messages(source_key TEXT,seq INTEGER,role TEXT,text TEXT,time_unix INTEGER,sender_name TEXT,sender_id INTEGER,qq_message_id INTEGER,recalled INTEGER,images TEXT,archived INTEGER,PRIMARY KEY(source_key,seq));
CREATE TABLE own_messages_scoped(conversation_key TEXT,native_message_id TEXT,text TEXT,at_unix INTEGER,PRIMARY KEY(conversation_key,native_message_id));
CREATE TABLE own_messages(message_id INTEGER PRIMARY KEY,text TEXT,at_unix INTEGER);
CREATE TABLE member_roles(uid TEXT,group_id INTEGER,role TEXT);
CREATE TABLE member_summaries(uid TEXT,scope TEXT,text TEXT,override_text TEXT,updated_unix INTEGER);
CREATE TABLE episodes(scope TEXT,title TEXT,summary TEXT,occurred_unix INTEGER,updated_unix INTEGER);
CREATE TABLE jargons(scope TEXT,phrase TEXT,meaning TEXT,status INTEGER,updated_unix INTEGER);
CREATE TABLE feishu_webhook_dedup(event_key TEXT PRIMARY KEY,seen_unix INTEGER);
CREATE TABLE members(uid TEXT PRIMARY KEY,name TEXT);
CREATE TABLE member_messages(uid TEXT);
CREATE TABLE prompt_templates(id INTEGER);
CREATE TABLE "unknown""table"(id INTEGER);
INSERT INTO "unknown""table" VALUES(1);
INSERT INTO settings VALUES(1,'{"BotPersona":"synthetic persona","FastReply":true,"FastModel":"fast-test","WhitelistGroups":"10001","pluginToken":"test-hidden"}',1);
INSERT INTO secrets VALUES('apiKey','test-hidden',1),('panelPassword','test-hidden-hash',1),('mcp_server_token:fixture','test-hidden-mcp',2),('model:primary','test-hidden',1),('ttsKey','test-hidden',2);
INSERT INTO model_providers VALUES('primary',8,'https://example.com/v1','test-model','model:primary',1,1,NULL),('second',-1,'https://example.com','test-model','env:QQCHAT_API_KEY',2,1,NULL),('off',0,'https://example.com','test-model','model:unconfigured',0,0,NULL),('unknown',0,'https://example.com','test-model','test-hidden',88,1,NULL);
INSERT INTO conversations(id,source_key,name,last_time_unix,updated_unix) VALUES('a','private:10001','legacy',20,30),('b','dm:10001','canonical',30,0),('c','group:10001','group',1,0),('d','official:private:10001','official',1,0),('e',NULL,'local',1,0),('f','WORKSPACE:owner','retired',1,0);
INSERT INTO members VALUES('10001','member');
INSERT INTO messages VALUES
 ('private:10001',1,'self','test-hidden-long',9,NULL,NULL,1,0,NULL,0),
 ('dm:10001',1,'peer','canonical',2,NULL,10001,1,0,NULL,0),
 ('private:10001',2,'peer','repeat',3,NULL,NULL,2,0,NULL,0),
 ('dm:10001',2,'peer','repeat',3,NULL,NULL,2,0,NULL,0),
 ('dm:10001',3,'self','one',4,NULL,NULL,NULL,0,NULL,0),
 ('private:10001',3,'peer','two',4,NULL,NULL,0,0,'[1,2]',0),
 ('private:10001',4,'peer','test-hidden',6,NULL,NULL,3,1,NULL,0),
 ('dm:10001',4,'peer','archive',6,NULL,NULL,4,0,NULL,1),
 ('group:10001',1,'peer','ambiguous',1,NULL,NULL,1,0,NULL,0),
 ('group:10001',2,'peer','specific',1,NULL,NULL,5,0,NULL,0),
 ('workspace:owner',1,'peer','test-hidden',1,NULL,NULL,7,0,NULL,0);
INSERT INTO own_messages_scoped VALUES('private:10001','2','copy',3),('dm:10001','6','extra',8);
INSERT INTO own_messages VALUES(1,'ambiguous',0),(5,'unique',1),(7,'orphan',0);
INSERT INTO member_roles VALUES('10001',10001,'admin');
INSERT INTO member_summaries VALUES('10001','private:10001','discard','override needle',9);
INSERT INTO episodes VALUES('group:10001','episode','separate',50,4);
INSERT INTO jargons VALUES('dm:10001','a','approved',1,0),('dm:10001','b','pinned',3,1),('dm:10001','c','rejected',2,1),('dm:10001','d','candidate',0,1);
INSERT INTO feishu_webhook_dedup VALUES('fixture',1);
INSERT INTO meta VALUES
 ('startup_count','7'),('plugin_settings:fixture','test-hidden'),('unknown_key','test-hidden'),
 ('configuration_access_roles','{"version":1,"entries":[{"key":{"platformId":"qq.private","scopeConversationKey":"group:10001","nativeUserId":"10001"},"role":4}]}'),
 ('configuration_conversation_profiles','{"version":1,"entries":[{"key":{"conversationKey":"official:private:10001"},"style":{"personaOverride":"test-hidden"},"pacing":{"groupContinuationWaitSeconds":10,"groupInterjectionProbability":85,"groupInterjectionCooldownSeconds":2,"proactiveEnabled":1},"capabilities":{"toolTier":2}},{"key":{"conversationKey":"group:10002"}}]}'),
 ('configuration_mcp_servers','{"version":1,"servers":[{"id":"fixture","endpoint":"https://example.com/mcp","enabled":true,"allowedTools":["one"],"readOnlyTools":["one","two"],"callTimeoutSeconds":100},{"id":"bad","endpoint":"https://test-hidden@example.com"}]}'),
 ('unified_memory_snapshot','{"SchemaVersion":1,"Revision":2,"State":{"Revision":2,"Entries":[{"Confirmed":true,"Subject":{"NativeUserId":"10001"},"Source":{"Conversation":{"PlatformId":"qq.private","Kind":1,"NativeTargetId":"10001"}},"Fact":{"Category":5,"Value":"confirmed"},"AllowSourceLocal":true,"SharedTargets":["official:group:10001","group:10001"]},{"Confirmed":true,"Subject":{"NativeUserId":"10001"},"Source":"group:10001","Fact":{"Category":5,"Value":"suppressed"},"AllowSourceLocal":true}],"Suppressions":[{"Subject":{"NativeUserId":"10001"},"Source":"group:10001"}]}}'),
 ('scheduler:jobs:v1','{"Jobs":[{"Enabled":true,"JobId":"fixture","CreatorUserId":"10001","Kind":"once_reminder","NextFireUnix":4102444800,"ScopeKey":"private:10001","PayloadJson":"{\"text\":\"test-hidden\"}"},{"Enabled":true,"JobId":"cron","CreatorUserId":"10001","Kind":"cron_text","CronExpr":"*/5 * * * *","TimezoneIana":"Asia/Shanghai","ScopeKey":"group:10001","PayloadJson":"{\"text\":\"cron\"}"},{"Enabled":true,"Kind":"cron_task","ScopeKey":"group:10001"},{"Enabled":true,"Kind":"once_reminder","NextFireUnix":1,"ScopeKey":"group:10001"}]}');
