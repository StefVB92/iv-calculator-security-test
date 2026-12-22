import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
const path=process.env.D92_WORKFLOW_PATH||new URL('../.github/workflows/natural-expiry-witness.yml',import.meta.url);
const yaml=readFileSync(path,'utf8');
const code=yaml.split("          node --input-type=module <<'JS'\n")[1].split('\n          JS\n')[0].split('\n').map(l=>l.slice(10)).join('\n');
const stop=code.lastIndexOf('\ntry {\n  await main(process.env);');
assert(stop>0);
const {context,jwt,tokenReceipt,ruleCheck,explicitDenial,waitTarget,run}=await import('data:text/javascript;base64,'+Buffer.from(code.slice(0,stop)).toString('base64'));
const main='a'.repeat(40),t=Date.parse('2026-12-22T22:00:00Z');
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const env={WRITER:'IV',GITHUB_REPOSITORY:'StefVB92/iv-calculator-security-test',GITHUB_REPOSITORY_ID:'1504429199',GITHUB_REF:'refs/heads/main',GITHUB_ACTOR:'StefVB92',GITHUB_TRIGGERING_ACTOR:'StefVB92',GITHUB_EVENT_NAME:'workflow_dispatch',GITHUB_RUN_ATTEMPT:'1',GITHUB_SHA:main,GITHUB_RUN_ID:'123456789'};
const ctx=context(env);
const ids=[30048855,30142922,30142994,30057306,30057367,30057381];
const all=['creation','deletion','non_fast_forward','update'];
const admins=[{actor_type:'RepositoryRole',actor_id:5,bypass_mode:'always'}];
const details={30048855:['branch',['refs/heads/test-*-data'],[],all,[]],30142922:['branch',['refs/heads/test-iv-data'],[],['update'],admins],30142994:['branch',['refs/heads/test-xp-data'],[],['update'],admins],30057306:['branch',['~ALL'],[],all.slice(0,3),[]],30057367:['branch',['~ALL'],['refs/heads/test-iv-data','refs/heads/test-xp-data'],['update'],admins],30057381:['tag',['~ALL'],[],all,[]]};
const info=id=>{const [target,include,exclude,rules,bypass_actors]=details[id];return{id,target,source:'StefVB92/iv-calculator-security-test',source_type:'Repository',enforcement:'active',conditions:{ref_name:{include,exclude}},rules:rules.map(type=>({type})),bypass_actors}};
const scope={total_count:1,repositories:[{id:1504429199,full_name:'StefVB92/iv-calculator-security-test'}]};
const ref={'main':main,'test-iv-data':'ed66aec30ae76a6cff1dbdf698da28fc08947db7','test-xp-data':'bf27c5d40d15584a0a20f860501cdc3ebc7e184c','test-gate':'f3068f92edd3a96a5304a8931d24a58629d943f8','test-legacy':'f36dddf4f89060d653e74a1aefee139ca8a3dc5f'};
const child='b'.repeat(40),tree='c'.repeat(40),old='old-token-fixture',fresh='fresh-token-fixture',P='/repos/StefVB92/iv-calculator-security-test';
function fixture(opts={}){
 let ms=t,mints=0,patches=0,closedChecks=0;const calls=[],logs=[];
 const reply=(status,payload={})=>({status,payload,serverDate:ms,id:'ABCD:123'});
 const request=async(method,path,token,body)=>{
  calls.push({method,path,token,body,ms});
  if(path==='/app/installations/195278313/access_tokens'){
   assert.deepEqual(body,{repository_ids:[1504429199],permissions:{contents:'write'}});
   mints++;return reply(201,{token:mints===1?old:opts.sameToken?old:fresh,expires_at:new Date(ms+3600000).toISOString(),permissions:{contents:'write',metadata:'read'},repositories:scope.repositories});
  }
  if(path==='/installation/token'&&method==='DELETE')return reply(opts.revokeFail?500:204);
  if(path==='/installation/repositories?per_page=100')return token===old&&ms>=t+3600000?reply(opts.oldRead??401):reply(200,opts.scopeBad?{total_count:2}:scope);
  if(path===P+'/git/matching-refs/heads/')return reply(200,Object.entries(ref).map(([name,value])=>({ref:'refs/heads/'+name,object:{type:'commit',sha:opts.headBad&&name==='test-xp-data'?'d'.repeat(40):value}})));
  if(path===P+'/git/matching-refs/tags/'||path===P+'/releases?per_page=100')return reply(200,[]);
  if(path===P+'/rulesets?per_page=100'){closedChecks++;return reply(200,ids.map(id=>({id,enforcement:opts.rulesBad&&closedChecks>=opts.rulesBad?'disabled':'active'})));}
  if(path.startsWith(P+'/rulesets/'))return reply(200,info(Number(path.split('/').pop())));
  if(path.startsWith(P+'/rules/branches/')){
   const writer=path.includes('test-iv-data')?30142922:30142994;
   return reply(200,[30057306,30048855,writer].flatMap(id=>details[id][3].map(type=>({ruleset_id:id,type}))));
  }
  if(path===P+'/git/commits/'+ref['test-iv-data'])return reply(200,{sha:ref['test-iv-data'],tree:{sha:tree}});
  if(method==='POST'&&path===P+'/git/commits')return reply(201,{sha:child});
  if(path===P+'/git/commits/'+child)return reply(200,{sha:child,tree:{sha:tree},parents:[{sha:opts.badChild?main:ref['test-iv-data']}]});
  if(method==='PATCH'){
   assert.equal(path,P+'/git/refs/heads/test-iv-data');assert.deepEqual(body,{sha:child,force:false});patches++;
   if(patches===1)return reply(opts.baseline??422,{message:opts.genericBaseline?'Generic error':'GH013 repository rule violations found'});
   if(patches===2)return reply(opts.oldWrite??401,{});
   return reply(opts.freshWrite??422,{message:opts.genericFresh?'Generic error':'GH013 repository rule violations found'});
  }
  throw Error('unexpected path');
 };
 const go=()=>run(ctx,privateKey,{request,wall:()=>ms,mono:()=>ms-t,pause:async n=>{ms+=n},emit:x=>logs.push(x)});
 return {go,calls,logs};
}
test('exact sandbox manual context only',()=>assert.equal(ctx.app,6313361));
for(const [k,v] of Object.entries({GITHUB_REPOSITORY:'StefVB92/iv-calculator',GITHUB_REPOSITORY_ID:'1',GITHUB_REF:'refs/heads/test-iv-data',GITHUB_ACTOR:'someone',GITHUB_TRIGGERING_ACTOR:'someone',GITHUB_EVENT_NAME:'push',GITHUB_RUN_ATTEMPT:'2',GITHUB_SHA:'x',GITHUB_RUN_ID:'bad',WRITER:'other'}))test('context rejects '+k,()=>assert.throws(()=>context({...env,[k]:v})));
test('JWT signs eight-minute bounded assertion',()=>{const token=jwt(ctx.app,privateKey,t);const [h,p,s]=token.split('.');assert.equal(JSON.parse(Buffer.from(p,'base64url')).exp,Math.floor(t/1000)+480);assert(verify('RSA-SHA256',Buffer.from(h+'.'+p),publicKey,Buffer.from(s,'base64url')));});
test('mint receipt rejects excess permissions',()=>assert.throws(()=>tokenReceipt({status:201,serverDate:t,payload:{token:old,expires_at:new Date(t+3600000).toISOString(),permissions:{contents:'write',administration:'write'},repositories:scope.repositories}},t)));
test('mint receipt rejects overlong lifetime',()=>assert.throws(()=>tokenReceipt({status:201,serverDate:t,payload:{token:old,expires_at:new Date(t+7200000).toISOString(),permissions:{contents:'write'},repositories:scope.repositories}},t)));
test('fixed hard stop rules and no bypass',()=>assert.equal(ruleCheck(info(30048855),30048855),true));
test('hard stop added bypass refuses',()=>assert.throws(()=>ruleCheck({...info(30048855),bypass_actors:admins},30048855)));
test('missing bypass metadata not claimed as observed',()=>{const r=info(30048855);delete r.bypass_actors;assert.equal(ruleCheck(r,30048855),false)});
test('deny generic 422',()=>assert.equal(explicitDenial({status:422,payload:{message:'validation failed'}}),false));
test('require both 65min monotonic and expiry margin',()=>assert.equal(waitTarget(t+3600000,0,3900000,t+3899999),1));
test('successful closed witness, no raw token readback in logs',async()=>{const f=fixture();await f.go();const p=f.calls.filter(c=>c.method==='PATCH');assert.deepEqual(p.map(x=>x.token),[old,old,fresh]);assert(p[1].ms>=t+3900000);assert.equal(f.calls.filter(c=>c.method==='DELETE'&&c.token===old).length,0);assert.equal(f.calls.filter(c=>c.method==='DELETE'&&c.token===fresh).length,1);assert(f.logs.some(x=>x.includes('natural-expiry-witness-complete-closed')));assert(f.logs.every(x=>!x.includes(old)&&!x.includes(fresh)));});
for(const [name,opts,maxPatch] of [
 ['scope mismatch',{scopeBad:true},0],['head mismatch',{headBad:true},0],['rule disabled',{rulesBad:1},0],
 ['wrong child parent',{badChild:true},0],['generic baseline deny',{genericBaseline:true},1],
 ['baseline succeeded',{baseline:200},1],['closure changes before expiry probes',{rulesBad:3},1],
 ['old read unexpectedly 200',{oldRead:200},1],['old write blocked by rule not auth',{oldWrite:422},2],
 ['old write unexpectedly successful',{oldWrite:200},2],['fresh generic denial',{genericFresh:true},3],
 ['fresh write unexpectedly successful',{freshWrite:200},3],['fresh token not distinct',{sameToken:true},1],
 ['fresh revoke fails',{revokeFail:true},3],
])test(name,async()=>{const f=fixture(opts);await assert.rejects(f.go());assert.equal(f.calls.filter(c=>c.method==='PATCH').length,maxPatch);assert(!f.logs.some(x=>x.includes('natural-expiry-witness-complete-closed')));});
