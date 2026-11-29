"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { handleStableModelAsset, isAllowedCdn } = require("../../lib/server/bacha/sovaHfAssetBroker");
const fixture = {channel:"stable", approval:"approved", generation:3, hf_revision:"a".repeat(40),
  minAppVersion:"0.1.0", compatible_sdk:{min:"0.1.0", maxExclusive:"0.2.0"}};
const request = (name="manifest.json", generation=3) => new Request("https://example.test/api/v1/models/sova/asset?name="+encodeURIComponent(name)+"&generation="+generation+"&appVersion=0.1.0&sdkVersion=0.1.0");
test("only fixed HTTPS HF CDN destinations allowed", () => {
  assert.equal(isAllowedCdn("https://cas-bridge.xethub.hf.co/x"),true);
  assert.equal(isAllowedCdn("https://cas-bridge.xethub.hf.co.evil.example/x"),false);
  assert.equal(isAllowedCdn("http://cas-bridge.xethub.hf.co/x"),false);
});
test("private HF metadata broker uses immutable revision and server credential", async () => {
  const result = await handleStableModelAsset(request(), {catalog:[fixture],token:"test-token",
    fetchImpl:async(url, opts) => {
      assert.equal(url,"https://huggingface.co/ultronstudio/SOVA/resolve/"+"a".repeat(40)+"/manifest.json");
      assert.equal(opts.headers.Authorization,"Bearer test-token");
      assert.equal(opts.redirect,"manual");
      return new Response("{}");
    }});
  assert.equal(result.dataBase64,Buffer.from("{}").toString("base64"));
});
test("no fetching for unapproved generation or unsafe file", async () => {
  const opts={catalog:[fixture],token:"test-token",fetchImpl:async()=>{throw Error("must not fetch");}};
  await assert.rejects(handleStableModelAsset(request("model.safetensors"),opts),e=>e.status===400);
  await assert.rejects(handleStableModelAsset(request("manifest.json",2),opts),e=>e.status===404);
});
test("rejects untrusted redirect", async () => {
  await assert.rejects(handleStableModelAsset(request(),{catalog:[fixture],token:"t",
    fetchImpl:async()=>new Response(null,{status:302,headers:{location:"https://evil.example/x"}})}),e=>e.status===503);
});

test("follows only the exact same-origin HF resolve-cache for small files", async () => {
  let calls = 0;
  const result = await handleStableModelAsset(request(), {catalog:[fixture],token:"test-token",
    fetchImpl:async(url, opts) => {
      assert.equal(opts.headers.Authorization,"Bearer test-token");
      if (++calls === 1) return new Response(null,{status:307,headers:{
        location:"/api/resolve-cache/models/ultronstudio/SOVA/"+"a".repeat(40)+"/manifest.json"}});
      assert.equal(url,"https://huggingface.co/api/resolve-cache/models/ultronstudio/SOVA/"+"a".repeat(40)+"/manifest.json");
      return new Response("{}");
    }});
  assert.equal(calls,2);
  assert.equal(result.dataBase64,Buffer.from("{}").toString("base64"));
});
