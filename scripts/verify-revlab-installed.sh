#!/bin/sh
# Validate previously collected evidence only. Do not contact the installation.
set -eu
if [ "$#" -ne 5 ]; then
  echo 'usage: verify-revlab-installed.sh RELEASE_MANIFEST APP_PATH ORIGIN TEST_INSTANCE_JSON DEVICE_MATRIX_JSON' >&2
  exit 2
fi
exec node --input-type=module - "$@" <<'JS'
import { createHash } from 'node:crypto';
import { createReadStream, lstatSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, relative, resolve, sep } from 'node:path';
const [manifestFile, appPath, origin, instanceFile, matrixFile] = process.argv.slice(2);
const output = {schema_version:1, mode:'offline_evidence_check', installation:'not_run', devices:'not_run', checks:[]};
const digest = /^[0-9a-f]{64}$/;
function requireField(condition, message) { if (!condition) throw Error(message); }
function load(file) {
  const stat = lstatSync(file);
  requireField(stat.isFile() && stat.size <= 2**20, 'expected a regular JSON document up to 1 MiB');
  return JSON.parse(readFileSync(file,'utf8'));
}
async function verifyFile(root, item) {
  requireField(typeof item?.path==='string' && !isAbsolute(item.path) && digest.test(item.sha256), 'invalid artifact reference');
  const file = resolve(root,item.path);
  const rel = relative(root,file);
  requireField(rel && !isAbsolute(rel) && rel!== '..' && !rel.startsWith('..'+sep) && realpathSync(file)===file && lstatSync(file).isFile(), 'invalid evidence location');
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(file)) hash.update(chunk);
  requireField(hash.digest('hex')===item.sha256, 'artifact digest mismatch');
}
try {
  const release=load(manifestFile), instance=load(instanceFile), matrix=load(matrixFile);
  const url=new URL(origin);
  requireField(['https:','http:'].includes(url.protocol) && url.origin===origin && instance.origin===origin && instance.isolated===true,'invalid isolated instance origin');
  const releaseSHA=createHash('sha256').update(readFileSync(manifestFile)).digest('hex');
  requireField(instance.release_sha256===releaseSHA && matrix.release_sha256===releaseSHA,'release identity mismatch');
  requireField(release.schema_version===1 && release.app_id==='io.artex.revlab' && release.runtime_protocol===1,'invalid release identity or protocol');
  const app=realpathSync(appPath);
  for(const name of ['executable','resources','hostd']) await verifyFile(app,release.installed_files?.[name]);
  const required=['backup','startup','authenticated_routes','browser','shutdown','rollback'];
  for(const name of required){
    const item=instance.checks?.[name];
    requireField(['passed','failed','not_run'].includes(item?.status),`invalid ${name} status`);
    if(item.status!=='not_run'){
      requireField(Number.isFinite(Date.parse(item.recorded_at)),`invalid ${name} date`);
      await verifyFile(dirname(realpathSync(instanceFile)),item);
    }
    if(name==='shutdown'&&item.status==='passed')requireField(Number.isSafeInteger(item.active_before)&&item.active_before>0,'empty shutdown fixture');
    output.checks.push({name,status:item.status});
  }
  requireField(Array.isArray(matrix.entries),'invalid device evidence list');
  const kinds=new Set();
  for(const item of matrix.entries){
    requireField(['physical','emulator'].includes(item.kind)&&['passed','failed','not_run'].includes(item.status),'invalid matrix entry');
    if(item.status==='passed'){
      requireField(digest.test(item.apk_sha256)&&digest.test(item.test_apk_sha256)&&Number.isFinite(Date.parse(item.recorded_at)),'missing build or device identity');
      await verifyFile(dirname(realpathSync(matrixFile)),item);
      if(item.abi==='arm64-v8a')kinds.add(item.kind);
    }
  }
  const incomplete=output.checks.some(c=>c.status!=='passed')||kinds.size!==2||matrix.entries.some(c=>c.status!=='passed');
  output.evidence=incomplete?'incomplete':'consistent';
  if(incomplete)process.exitCode=2;
} catch(error) {output.evidence='invalid';output.error=error.message;process.exitCode=1;}
console.log(JSON.stringify(output));
JS
