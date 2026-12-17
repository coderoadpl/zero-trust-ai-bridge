export const v7ImageCommand = ['node', '--v8-pool-size=1', '--wasm-num-compilation-tasks=1', '--no-wasm-tier-up',
  '--no-wasm-dynamic-tiering', '--max-old-space-size=96', '--max-semi-space-size=4', '--wasm-max-mem-pages=4096',
  'apps/control-plane/src/entry.node.ts'];

export const imageInventoryCheck = `const fs=require('node:fs');const a=require('node:assert/strict');
  a.equal(process.getuid(),1000);
  a.deepEqual(fs.readFileSync('/proc/1/cmdline','utf8').split('\\0').filter(Boolean),${JSON.stringify(v7ImageCommand)});
  a.deepEqual(fs.readdirSync('/app').sort(),['adapters','apps','core','node_modules','package.json']);
  a.deepEqual(fs.readdirSync('/app/apps'),['control-plane']);
  a.deepEqual(fs.readdirSync('/app/adapters'),['crypto','v7-store']);
  a.deepEqual(fs.readdirSync('/app/adapters/crypto').sort(),['v7-object-id.ts','v7-process-lock.ts']);
  a.deepEqual(Object.keys(require('/app/package.json').dependencies).sort(),['@electric-sql/pglite','@hono/node-server','hono','zod']);
  a.equal(fs.existsSync('/usr/local/bin/ztab'),false); console.log('image-inventory=PASS');`;

export const principalSetup = `const fs=require('node:fs');
  fs.chmodSync('/volume',0o700);
  fs.chownSync('/volume',1000,1000);
  for(const [directory,file] of [['owner','owner.json'],['executor','seat-state.json'],['v7-update','main.ts']]) {
    fs.mkdirSync('/custody/'+directory,{mode:0o700});
    fs.writeFileSync('/custody/'+directory+'/'+file,'synthetic permission fixture',{mode:0o600});
  }
  fs.mkdirSync('/custody/legacy',{mode:0o777});
  fs.chmodSync('/custody/legacy',0o777);`;

export const principalCheck = `const fs=require('node:fs');const a=require('node:assert/strict');
  a.equal(process.getuid(),12345);
  fs.writeFileSync('/custody/legacy/a1-update','a1 positive control');
  a.equal(fs.readFileSync('/custody/legacy/a1-update','utf8'),'a1 positive control');
  for(const path of ['/custody/owner/owner.json','/custody/executor/seat-state.json','/custody/v7-update/main.ts']) {
    a.throws(()=>fs.readFileSync(path),{code:'EACCES'});
    a.throws(()=>fs.writeFileSync(path,'x'),{code:'EACCES'});
  }
  a.throws(()=>fs.writeFileSync('/custody/v7-update/main.ts.new','x'),{code:'EACCES'});
  a.throws(()=>fs.accessSync('/custody/v7-update/main.ts',fs.constants.X_OK),{code:'EACCES'});
  console.log('a1-principal=PASS');`;
