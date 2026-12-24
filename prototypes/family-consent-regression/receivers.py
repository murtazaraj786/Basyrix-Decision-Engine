import sqlite3
d=sqlite3.connect(':memory:')
d.executescript("""
CREATE TABLE circles(id TEXT PRIMARY KEY, epoch INT NOT NULL DEFAULT 0);
CREATE TABLE members(id TEXT PRIMARY KEY,circle TEXT,subject TEXT,adult int,role TEXT);
CREATE TABLE sessions(id TEXT PRIMARY KEY,subject TEXT,expires INT,revoked INT DEFAULT 0);
CREATE TABLE receipts(id TEXT PRIMARY KEY,circle TEXT,owner TEXT,session TEXT,recipient TEXT,epoch INT,expires INT,stop INT default 0);
CREATE TRIGGER join_epoch AFTER INSERT ON members BEGIN UPDATE circles SET epoch=epoch+1 WHERE id=NEW.circle;END;
CREATE TRIGGER leave_epoch AFTER DELETE ON members BEGIN UPDATE circles SET epoch=epoch+1 WHERE id=OLD.circle;END;
CREATE TRIGGER identity_epoch AFTER UPDATE OF id,circle,subject,adult,role ON members BEGIN UPDATE circles SET epoch=epoch+1 WHERE id IN(OLD.circle,NEW.circle);END;
INSERT INTO circles VALUES('family',0);
INSERT INTO members VALUES('a','family','adult-sharer',1,'member'),('p','family','named-parent',1,'member'),('g','family','guardian-not-chosen',1,'guardian'),('x','family','other-adult',1,'member');
INSERT INTO sessions VALUES('s','adult-sharer',2000,0),('p','named-parent',2000,0),('g','guardian-not-chosen',2000,0),('x','other-adult',2000,0);
INSERT INTO receipts SELECT 'receipt','family','adult-sharer','s','p',epoch,1300,0 FROM circles WHERE id='family';
""")
read="""SELECT r.id FROM receipts r JOIN circles c ON c.id=r.circle AND c.epoch=r.epoch
JOIN members o ON o.circle=r.circle AND o.subject=r.owner AND o.adult=1
JOIN members v ON v.circle=r.circle AND v.id=r.recipient AND v.adult=1
JOIN sessions os ON os.id=r.session AND os.subject=o.subject AND os.revoked=0
JOIN sessions vs ON vs.id=?1 AND vs.subject=v.subject AND vs.revoked=0
WHERE r.id=?2 AND r.stop=0 AND r.expires>?3 AND os.expires>?3 AND vs.expires>?3"""
def family(who,now=1000): return d.execute(read,(who,'receipt',now)).fetchone()
assert family('p')==('receipt',)
assert family('g') is None and family('x') is None
assert family('p',1300) is None
d.execute("UPDATE sessions SET revoked=1 WHERE id='s'");assert family('p') is None
d.execute("UPDATE sessions SET revoked=0 WHERE id='s'")
d.execute("UPDATE sessions SET revoked=1 WHERE id='p'");assert family('p') is None
d.execute("UPDATE sessions SET revoked=0 WHERE id='p'")
d.execute("INSERT INTO members VALUES('new','family','new-adult',1,'guardian')");assert family('p') is None
d.execute("DELETE FROM members WHERE id='new'");assert family('p') is None
d.execute("UPDATE receipts SET epoch=(SELECT epoch FROM circles WHERE id='family')") # synthetic renewed consent
assert family('p')==('receipt',)
d.execute("UPDATE receipts SET stop=1");assert family('p') is None
d.executescript("""
CREATE TABLE assets(id TEXT PRIMARY KEY,tenant TEXT,corporate int,revoked int,operatorVerified int,grant_enabled int);
CREATE TABLE asset_admin_sessions(id TEXT PRIMARY KEY,tenant TEXT,role TEXT,expires int,revoked int);
CREATE TABLE asset_status(asset TEXT,recipient_session TEXT,expires int,reported int,stopped int);
INSERT INTO assets VALUES('equipment','org1',1,0,1,1),('personal','org1',0,0,1,1),('unverified','org1',1,0,0,1);
INSERT INTO asset_admin_sessions VALUES('admin1','org1','tenant_admin',2000,0),('admin2','org2','tenant_admin',2000,0),('reader','org1','customer',2000,0);
INSERT INTO asset_status VALUES('equipment','admin1',1300,950,0),('personal','admin1',1300,950,0),('unverified','admin1',1300,950,0);
""")
query="""SELECT a.id,CASE WHEN s.reported>?3-100 THEN 'recent' ELSE 'stale' END AS freshness
FROM assets a JOIN asset_status s ON s.asset=a.id
JOIN asset_admin_sessions v ON v.id=?1 AND v.id=s.recipient_session AND v.tenant=a.tenant
WHERE a.id=?2 AND a.corporate=1 AND a.revoked=0 AND a.operatorVerified=1 AND a.grant_enabled=1 AND s.stopped=0 AND s.expires>?3 AND v.revoked=0 AND v.expires>?3 AND v.role='tenant_admin' AND s.reported<=?3"""
def enterprise(who,asset='equipment',now=1000): return d.execute(query,(who,asset,now)).fetchone()
assert enterprise('admin1')==('equipment','recent')
assert enterprise('admin1',now=1100)==('equipment','stale')
assert enterprise('admin1',now=1300) is None
assert enterprise('admin2') is None and enterprise('reader') is None and enterprise('p') is None
assert enterprise('admin1','personal') is None and enterprise('admin1','unverified') is None
d.execute("UPDATE asset_admin_sessions SET role='customer' WHERE id='admin1'");assert enterprise('admin1') is None
d.execute("UPDATE asset_admin_sessions SET role='tenant_admin' WHERE id='admin1'")
d.execute("UPDATE assets SET revoked=1 WHERE id='equipment'");assert enterprise('admin1') is None
d.execute("UPDATE assets SET revoked=0,grant_enabled=0 WHERE id='equipment'");assert enterprise('admin1') is None
d.execute("UPDATE assets SET grant_enabled=1 WHERE id='equipment'");d.execute("UPDATE asset_status SET stopped=1 WHERE asset='equipment'");assert enterprise('admin1') is None
print('Synthetic status-only SQLite recipient and tenant-bound estate tests passed: no locations, network, or production APIs')
# Interim migration: compare legacy dynamic membership and a bounded read contract
# with opaque synthetic receipt timestamps, never geographical data.
d.executescript("""
CREATE TABLE legacy_circles(id TEXT PRIMARY KEY, epoch int DEFAULT 0);
CREATE TABLE legacy_members(id TEXT PRIMARY KEY, circle TEXT, subject TEXT, joined int, sharing int, consent_epoch int, consent_start int);
CREATE TABLE legacy_latest(subject TEXT PRIMARY KEY, receipt TEXT, recorded int);
INSERT INTO legacy_circles VALUES('c',0),('unrelated',0);
INSERT INTO legacy_members VALUES('owner','c','A',100,1,0,100),('old','c','B',100,0,NULL,NULL),('other-owner','unrelated','C',100,1,0,100);
INSERT INTO legacy_latest VALUES('A','opaque-receipt',200);
CREATE TRIGGER freeze_join AFTER INSERT ON legacy_members BEGIN
 UPDATE legacy_circles SET epoch=epoch+1 WHERE id=NEW.circle;
 UPDATE legacy_members SET sharing=0,consent_epoch=NULL,consent_start=NULL WHERE circle=NEW.circle;
END;
CREATE TRIGGER freeze_leave AFTER DELETE ON legacy_members BEGIN
 UPDATE legacy_circles SET epoch=epoch+1 WHERE id=OLD.circle;
 UPDATE legacy_members SET sharing=0,consent_epoch=NULL,consent_start=NULL WHERE circle=OLD.circle;
END;
""")
legacy_read="SELECT p.receipt FROM legacy_members v JOIN legacy_members s ON s.circle=v.circle AND s.sharing=1 JOIN legacy_latest p ON p.subject=s.subject WHERE v.id=? AND s.id='owner'"
guarded_read="SELECT p.receipt FROM legacy_members v JOIN legacy_members s ON s.circle=v.circle AND s.sharing=1 JOIN legacy_circles c ON c.id=s.circle AND c.epoch=s.consent_epoch JOIN legacy_latest p ON p.subject=s.subject AND p.recorded>s.consent_start WHERE v.id=? AND s.id='owner'"
def guarded(viewer): return d.execute(guarded_read,(viewer,)).fetchone()
assert d.execute(legacy_read,('old',)).fetchone()==('opaque-receipt',)
assert guarded('old')==('opaque-receipt',)
# Before mitigation, adding a member leaves an existing share visible.
d.execute('DROP TRIGGER freeze_join')
d.execute("INSERT INTO legacy_members VALUES('new','c','D',300,0,NULL,NULL)")
assert d.execute(legacy_read,('new',)).fetchone()==('opaque-receipt',)
# Restore the proposed freeze, simulate a subsequent change.
d.executescript("""CREATE TRIGGER freeze_join AFTER INSERT ON legacy_members BEGIN
 UPDATE legacy_circles SET epoch=epoch+1 WHERE id=NEW.circle;
 UPDATE legacy_members SET sharing=0,consent_epoch=NULL,consent_start=NULL WHERE circle=NEW.circle; END;""")
d.execute("INSERT INTO legacy_members VALUES('new2','c','E',400,0,NULL,NULL)")
assert guarded('old') is None and guarded('new') is None
assert d.execute("SELECT sharing FROM legacy_members WHERE id='other-owner'").fetchone()==(1,)
# Explicit synthetic re-consent does not republish the old receipt.
d.execute("UPDATE legacy_members SET sharing=1,consent_start=500,consent_epoch=(SELECT epoch FROM legacy_circles WHERE id='c') WHERE id='owner'")
assert guarded('new') is None
d.execute("UPDATE legacy_latest SET receipt='new-consented-receipt',recorded=501 WHERE subject='A'")
assert guarded('new')==('new-consented-receipt',)
d.execute("DELETE FROM legacy_members WHERE id='new2'")
assert guarded('new') is None
# Event feed: use opaque sensitive flags, preserve harmless event status, strip sensitive detail for pre-join rows.
d.executescript("""
CREATE TABLE fixture_events(id TEXT,circle TEXT,kind TEXT,created int,private_detail TEXT);
INSERT INTO fixture_events VALUES('sos','c','sos',200,'private-marker'),('arrival','c','arrived',210,'private-marker'),('checkin','c','checkin',220,NULL);
""")
rows=d.execute("""SELECT e.kind,CASE WHEN e.created>v.joined THEN e.private_detail ELSE NULL END FROM fixture_events e JOIN legacy_members v ON v.circle=e.circle WHERE v.id='new' ORDER BY e.id""").fetchall()
assert rows==[('arrived',None),('checkin',None),('sos',None)]
d.executescript("""ALTER TABLE legacy_members ADD COLUMN role TEXT DEFAULT 'member';
CREATE TRIGGER freeze_identity AFTER UPDATE OF id,circle,subject,role ON legacy_members BEGIN
 UPDATE legacy_circles SET epoch=epoch+1 WHERE id IN(OLD.circle,NEW.circle);
 UPDATE legacy_members SET sharing=0,consent_epoch=NULL,consent_start=NULL WHERE circle IN(OLD.circle,NEW.circle);
END;""")
d.execute("UPDATE legacy_members SET sharing=1,consent_start=600,consent_epoch=(SELECT epoch FROM legacy_circles WHERE id='c') WHERE id='owner'")
d.execute("UPDATE legacy_latest SET recorded=601 WHERE subject='A'")
assert guarded('old') is not None
d.execute("UPDATE legacy_members SET role='guardian' WHERE id='new'")
assert guarded('old') is None and guarded('new') is None
print('Legacy dynamic-membership disclosure reproduced on opaque synthetic receipts; freeze/expiry/new-consent read regression and safe event redaction passed')
