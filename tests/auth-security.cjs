const { test } = require("node:test");
const assert = require("node:assert/strict");
const express = require("express");
const { createHmac, randomBytes } = require("node:crypto");
process.env.AUTH_TOKEN_SECRET = randomBytes(32).toString("hex");
process.env.SESSION_SECRET = randomBytes(32).toString("hex");
const { issueToken, verifyToken, requireAuthConfiguration } = require("../dist/server/auth/token");
const { isAuthenticatedToken } = require("../dist/server/auth/middleware");
const { patientScope, patientFilter, blockUnsafeDebug } = require("../dist/server/auth/patient-access");

const person = (id, accountType, facilityId = null, isActive = true) => ({ id, accountType, facilityId, facilityStaffFacilityId: null, isActive });
const accounts = { a:person("a","Patient"), b: person("b","Family Member"), staff: person("staff","Facility Staff","f1"), foreign:person("foreign","Facility Staff","f2"), inactive: person("inactive","Patient",null,false) };
const records = { 1:{userId:"a",facilityId:"f1"}, 2:{userId:"b",facilityId:"f2"} };
const store = { getUser:async id=>accounts[id], getPatient:async id=>records[id] };
function signedExpired() {
  const payload = Buffer.from(JSON.stringify({sub:"a",exp:Math.floor(Date.now()/1000)-1})).toString("base64url");
  const sig = createHmac("sha256",process.env.AUTH_TOKEN_SECRET).update("calmpath-v1."+payload).digest("base64url");
  return "v1."+payload+"."+sig;
}
test("secure configuration and token expiry",()=>{
  assert.equal(requireAuthConfiguration(),process.env.SESSION_SECRET);
  const t=issueToken("a");
  assert.equal(verifyToken(t),"a");
  assert.equal(verifyToken(signedExpired()),undefined);
  const [v,p,sig]=t.split(".");
  const altered=Buffer.from(JSON.stringify({sub:"b",exp:9999999999})).toString("base64url");
  assert.equal(verifyToken([v,altered,sig].join(".")),undefined);
  assert.equal(verifyToken(Buffer.from(JSON.stringify({userId:"a"})).toString("base64")),undefined);
  const original=process.env.AUTH_TOKEN_SECRET;
  delete process.env.AUTH_TOKEN_SECRET;
  assert.throws(requireAuthConfiguration);
  process.env.AUTH_TOKEN_SECRET=original;
});
test("tenant-derived filters ignore query parameters",()=>{
  assert.deepEqual(patientFilter(accounts.a),{userId:"a"});
  assert.deepEqual(patientFilter(accounts.b),{userId:"b"});
  assert.deepEqual(patientFilter(accounts.staff),{facilityId:"f1"});
  assert.equal(patientFilter(accounts.inactive),undefined);
  assert.equal(patientFilter(person("s","Facility Staff")),undefined);
});
test("actual Express middleware HTTP boundary",async()=>{
  const app=express();
  app.use(blockUnsafeDebug);
  app.use("/api/patients/:id",isAuthenticatedToken,patientScope(store));
  app.get("/api/patients/:id/notes",(req,res)=>res.json({ok:true,id:req.params.id}));
  app.delete("/api/patients/:id",(req,res)=>res.json({ok:true}));
  app.get("/api/debug/users",(req,res)=>res.sendStatus(200));
  app.post("/api/billing/manual-activate",(req,res)=>res.sendStatus(200));
  const server=app.listen(0,"127.0.0.1");
  await new Promise(resolve=>server.on("listening",resolve));
  const url="http://127.0.0.1:"+server.address().port;
  async function call(path,token,method="GET"){
    return (await fetch(url+path,{method,headers:token?{Authorization:"Bearer "+token}:{}})).status;
  }
  try {
    assert.equal(await call("/api/patients/1/notes"),401);
    assert.equal(await call("/api/patients/1/notes",Buffer.from(JSON.stringify({userId:"a"})).toString("base64")),401);
    assert.equal(await call("/api/patients/1/notes",signedExpired()),401);
    assert.equal(await call("/api/patients/1/notes",issueToken("a")),200);
    assert.equal(await call("/api/patients/2/notes",issueToken("a")),404);
    assert.equal(await call("/api/patients/2",issueToken("a"),"DELETE"),404);
    assert.equal(await call("/api/patients/2/notes",issueToken("b")),200);
    assert.equal(await call("/api/patients/1/notes",issueToken("staff")),200);
    assert.equal(await call("/api/patients/1/notes",issueToken("foreign")),404);
    assert.equal(await call("/api/patients/1/notes",issueToken("inactive")),403);
    assert.equal(await call("/api/patients/1/notes",issueToken("unknown")),403);
    assert.equal(await call("/api/patients/1abc/notes",issueToken("staff")),400);
    assert.equal(await call("/API/DEBUG/USERS/",issueToken("staff")),404);
    assert.equal(await call("/api/billing/manual-activate",issueToken("staff"),"POST"),404);
  } finally { await new Promise(resolve=>server.close(resolve)); }
});
