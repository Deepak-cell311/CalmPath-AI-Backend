// Synthetic PostgreSQL WASM (not a remote database), real Drizzle storage and Express handlers.
const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { randomBytes } = require("node:crypto");
const express = require("express");
const { PGlite } = require("@electric-sql/pglite");
const { drizzle } = require("drizzle-orm/pglite");
const schema = require("../dist/shared/schema");
process.env.AUTH_TOKEN_SECRET = randomBytes(32).toString("hex");
process.env.SESSION_SECRET = randomBytes(32).toString("hex");
const { issueToken } = require("../dist/server/auth/token");
const { registerPatientResourceRoutes } = require("../dist/server/patient-resource-routes");
let pg, server, url;
before(async () => {
  pg = new PGlite();
  // Use the canonical checked-in journal, not unrelated/manual migration files.
  const dir = join(__dirname, "../migrations");
  const journal = JSON.parse(readFileSync(join(dir, "meta/_journal.json"), "utf8"));
  for (const entry of journal.entries) {
    // Historical 0001 casts varchar defaults to enum before dropping them (SQLSTATE 42804).
    // Normalize only this disposable fixture; do not rewrite deployed migration history.
    if (entry.tag === "0001_grey_veda") {
      await pg.exec('ALTER TABLE patients ALTER COLUMN care_level DROP DEFAULT; ALTER TABLE users ALTER COLUMN role DROP DEFAULT;');
    }
    await pg.exec(readFileSync(join(dir, entry.tag + ".sql"), "utf8").replaceAll("--> statement-breakpoint", ""));
  }
  await pg.exec(`
    INSERT INTO facilities (id, name) VALUES ('f1','Synthetic facility A'),('f2','Synthetic facility B');
    INSERT INTO users (id, account_type, facility_id, facility_staff_facility_id, password_hash, is_active) VALUES
      ('owner-a','Patient',null,null,'synthetic',true),
      ('owner-b','Family Member',null,null,'synthetic',true),
      ('staff-a','Facility Staff',null,'f1','synthetic',true),
      ('staff-b','Facility Staff','f2',null,'synthetic',true),
      ('inactive','Patient',null,null,'synthetic',false),
      ('staff-none','Facility Staff',null,null,'synthetic',true);
    INSERT INTO users (id, account_type, facility_id, password_hash, is_active, first_name, last_name, email, phone_number, used_invite_code) VALUES
      ('family-a','Family Member','f1','synthetic',true,'Family A','Test','family-a@example.invalid','0000000001',true),
      ('family-b','Family Member','f2','synthetic',true,'Family B','Test','family-b@example.invalid','0000000002',true),
      ('family-uninvited','Family Member','f1','synthetic',true,'Not invited','Test','not-invited@example.invalid','0000000003',false);

    INSERT INTO patients (id, user_id, facility_id, first_name, last_name, status) VALUES
      (101,'owner-a','f1','Synthetic A','Test','ok'),
      (202,'owner-b','f2','Synthetic B','Test','anxious');
    INSERT INTO therapeutic_photos (id, patient_id, url) VALUES (11,101,'/synthetic/a'),(22,202,'/synthetic/b');
    INSERT INTO medications (id, patient_id, name) VALUES (11,101,'Synthetic record A'),(22,202,'Synthetic record B');
    INSERT INTO reminders (id, patient_id, message, scheduled_time) VALUES
      (11,101,'Synthetic reminder A','2099-01-01'),(22,202,'Synthetic reminder B','2099-01-01');
    INSERT INTO alerts (id, patient_id, type, message, is_read) VALUES
      (11,101,'synthetic','Alert A',false),(22,202,'synthetic','Alert B',false);
  `);
  // Substitute only the database connection. DatabaseStorage methods are the production implementation.
  require.cache[require.resolve("../dist/server/db")] = {
    exports: { db: drizzle(pg, { schema }) }
  };
  const { DatabaseStorage } = require("../dist/server/storage");
  const app = express();
  app.use(express.json());
  registerPatientResourceRoutes(app, new DatabaseStorage());
  server = app.listen(0, "127.0.0.1");
  await new Promise(resolve => server.on("listening", resolve));
  url = "http://127.0.0.1:" + server.address().port;
});
after(async () => {
  if (server) await new Promise(resolve => server.close(resolve));
  if (pg) await pg.close();
});
async function request(method, path, account, body, literalToken) {
  const token = literalToken ?? (account && issueToken(account));
  const res = await fetch(url + path, {
    method,
    headers: { ...(token ? { Authorization: "Bearer " + token } : {}), ...(body === undefined ? {} : {"Content-Type":"application/json"}) },
    ...(body === undefined ? {} : {body:JSON.stringify(body)})
  });
  return { status: res.status, body: res.status === 204 ? undefined : await res.json() };
}
const status = async (...args) => (await request(...args)).status;
const routes = [
  ["DELETE","/api/photos/11"], ["DELETE","/api/medications/11"],
  ["PUT","/api/reminders/11",{message:"changed"}], ["DELETE","/api/reminders/11"],
  ["POST","/api/reminders/11/complete"], ["PATCH","/api/alerts/11/read"],
  ["GET","/api/alerts"], ["GET","/api/analytics/status-counts"]
];
for (const [method,path,body] of routes) {
  test(method + " " + path + " rejects missing and unsigned token", async () => {
    assert.equal(await status(method,path,null,body),401);
    assert.equal(await status(method,path,null,body,Buffer.from(JSON.stringify({userId:"owner-a"})).toString("base64")),401);
  });
}
test("inactive, unknown and unassigned accounts denied across all routes", async () => {
  for (const [method,path,body] of routes) for (const actor of ["inactive","unknown","staff-none"]) {
    assert.equal(await status(method,path,actor,body),403);
  }
});
test("other tenant cannot mutate photo, medication, reminder or alert; unknown IDs look identical", async () => {
  for (const [method,path,body] of routes.slice(0,6)) {
    for (const actor of ["owner-b","staff-b"]) {
      const foreign = await request(method,path,actor,body);
      const absent = await request(method,path.replace("/11","/999"),actor,body);
      assert.deepEqual(foreign,absent);
      assert.equal(foreign.status,404);
    }
  }
  assert.deepEqual((await pg.query("select id from therapeutic_photos order by id")).rows,[{id:11},{id:22}]);
  assert.deepEqual((await pg.query("select id from medications order by id")).rows,[{id:11},{id:22}]);
  assert.deepEqual((await pg.query("select id,message,is_completed from reminders order by id")).rows,[
    {id:11,message:"Synthetic reminder A",is_completed:false},
    {id:22,message:"Synthetic reminder B",is_completed:false}
  ]);
  assert.deepEqual((await pg.query("select id,is_read from alerts order by id")).rows,[{id:11,is_read:false},{id:22,is_read:false}]);
});
test("malformed and out-of-range IDs rejected before SQL mutation", async () => {
  for (const [method,path,body] of routes.slice(0,6)) for (const bad of ["11abc","0","-1","2147483648","01"]) {
    assert.equal(await status(method,path.replace("/11","/"+bad),"owner-a",body),400);
  }
});
test("alert lists and analytics restricted to actor; query scope ignored", async () => {
  for (const [actor,id,expected] of [["owner-a",11,"ok"],["staff-a",11,"ok"],["owner-b",22,"anxious"],["staff-b",22,"anxious"]]) {
    const alerts = await request("GET","/api/alerts?facilityId=f2&userId=owner-b",actor);
    assert.equal(alerts.status,200); assert.deepEqual(alerts.body.map(a=>a.id),[id]);
    const count = await request("GET","/api/analytics/status-counts?facilityId=f2&userId=owner-b",actor);
    assert.deepEqual(count,{status:200,body:[{status:expected,count:1}]});
  }
});
test("patient reassignment and current staff scope take effect immediately", async () => {
  await pg.exec("UPDATE patients SET facility_id = 'f2' WHERE id=101");
  assert.equal(await status("PATCH","/api/alerts/11/read","staff-a"),404);
  const list = await request("GET","/api/alerts","staff-a");
  assert.deepEqual(list,{status:200,body:[]});
  await pg.exec("UPDATE patients SET facility_id = 'f1' WHERE id=101");
  await pg.exec("UPDATE users SET is_active=false WHERE id='staff-a'");
  assert.equal(await status("GET","/api/alerts","staff-a"),403);
  await pg.exec("UPDATE users SET is_active=true WHERE id='staff-a'");
});
test("owner and facility staff can mutate own resources; reminder fields cannot reassign ownership", async () => {
  for (const body of [{scheduledTime:"bad"},{scheduledTime:"2000-01-01"},{isActive:"true"},{message:""},{patientId:202}]) {
    assert.equal(await status("PUT","/api/reminders/11","owner-a",body),400);
  }
  const updated = await request("PUT","/api/reminders/11","owner-a",{message:"Updated fictional reminder",patientId:202,createdBy:"owner-b",isActive:false});
  assert.equal(updated.status,200);
  assert.equal(updated.body.patientId,101);
  assert.equal(updated.body.message,"Updated fictional reminder");
  assert.equal(updated.body.isActive,false);
  assert.equal(await status("POST","/api/reminders/11/complete","staff-a"),200);
  assert.equal((await pg.query("select is_completed from reminders where id=11")).rows[0].is_completed,true);
  assert.equal(await status("PATCH","/api/alerts/11/read","staff-a"),200);
  assert.deepEqual((await request("GET","/api/alerts","owner-a")).body,[]);
  assert.equal(await status("DELETE","/api/photos/11","owner-a"),200);
  assert.equal(await status("DELETE","/api/medications/11","staff-a"),200);
  assert.equal(await status("DELETE","/api/reminders/11","owner-a"),204);
  assert.equal(await status("DELETE","/api/photos/11","owner-a"),404);
  for (const table of ["therapeutic_photos","medications","reminders"]) {
    assert.deepEqual((await pg.query("select id from "+table)).rows,[{id:22}]);
  }
  assert.deepEqual((await pg.query("select id,is_read from alerts order by id")).rows,[{id:11,is_read:true},{id:22,is_read:false}]);
});


test("facility member GET requires signed eligible staff, not a personal member", async () => {
  const route="/api/facility/members";
  assert.equal(await status("GET",route),401);
  assert.equal(await status("GET",route,null,undefined,Buffer.from(JSON.stringify({userId:"staff-a"})).toString("base64")),401);
  for (const actor of ["owner-a","owner-b","family-a","inactive","staff-none","unknown"]) {
    assert.equal(await status("GET",route+"?facilityId=f1",actor),403);
  }
});
test("facility membership listing is tenant-scoped and rejects foreign or ambiguous facility query", async () => {
  const route="/api/facility/members";
  const a = await request("GET",route,"staff-a");
  assert.equal(a.status,200);
  assert.deepEqual(a.body.map(row=>row.id),[101,"family-a"]);
  assert.deepEqual(await request("GET",route+"?facilityId=f1","staff-a"),a);
  assert.equal(await status("GET",route+"?facilityId=f2","staff-a"),403);
  assert.equal(await status("GET",route+"?facilityId=f1&facilityId=f2","staff-a"),403);
  const b = await request("GET",route,"staff-b");
  assert.equal(b.status,200);
  assert.deepEqual(b.body.map(row=>row.id),[202,"family-b"]);
  assert.equal(await status("GET",route+"?facilityId=f1","staff-b"),403);
});
test("member response is limited to dashboard fields; contact, subscription and clinical data omitted", async () => {
  const result = await request("GET","/api/facility/members","staff-a");
  assert.equal(result.status,200);
  const keys=["displayName","firstName","id","lastName","roomNumber","status","type"];
  for (const member of result.body) assert.deepEqual(Object.keys(member).sort(),keys);
  assert.equal(result.body[0].type,"patient");
  assert.equal(result.body[1].type,"family_member");
  assert.equal(result.body[1].displayName,"Family A Test");
  assert.equal(result.body[1].roomNumber,null);
});
test("facility member access follows reassignment, revocation and current invite membership", async () => {
  const route="/api/facility/members";
  await pg.exec("UPDATE users SET facility_staff_facility_id='f2' WHERE id='staff-a'");
  assert.equal(await status("GET",route+"?facilityId=f1","staff-a"),403);
  assert.deepEqual((await request("GET",route,"staff-a")).body.map(m=>m.id),[202,"family-b"]);
  await pg.exec("UPDATE users SET is_active=false WHERE id='staff-a'");
  assert.equal(await status("GET",route,"staff-a"),403);
  await pg.exec("UPDATE users SET is_active=true, facility_staff_facility_id='f1' WHERE id='staff-a'; UPDATE users SET used_invite_code=false WHERE id='family-a'");
  assert.deepEqual((await request("GET",route,"staff-a")).body.map(m=>m.id),[101]);
  await pg.exec("UPDATE users SET used_invite_code=true, is_active=false WHERE id='family-a'");
  const response=await request("GET",route,"staff-a");
  assert.equal(response.body.find(m=>m.id==="family-a").status,"inactive");
  await pg.exec("UPDATE users SET is_active=true WHERE id='family-a'");
});
