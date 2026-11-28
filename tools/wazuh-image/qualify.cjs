'use strict';
// Runs only inside the approved isolated image; no Docker socket or manager startup.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const {main,snapshot}=require('../wazuh-tls/qualify.cjs');
const hash=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
// mountinfo field 6 describes the mount itself. The superblock can still be rw.
function assertImageMount(file, mountinfo) {
  assert(file.startsWith('/usr/share/wazuh-dashboard/') && path.posix.resolve(file) === file,
    'Expected a canonical installed artifact path');
  let roots = 0;
  for (const line of mountinfo.trimEnd().split('\n')) {
    const fields = line.split(' ');
    assert(fields.length >= 10 && fields.indexOf('-') >= 6, 'Invalid mountinfo record');
    const point = fields[4].replace(/\\([0-7]{3})/g, (_, octal) => String.fromCharCode(parseInt(octal, 8)));
    assert(point.startsWith('/'), 'Invalid mount point');
    if (point === '/') {
      roots++;
      const options = fields[5].split(',');
      assert(options.includes('ro') && !options.includes('rw'), 'Writable image root');
    } else {
      assert(file !== point && !file.startsWith(point + '/'), 'Installed artifact covered by another mount');
    }
  }
  assert.equal(roots, 1, 'Expected one image root');
}

function installedReader() {
  // The pre-start inspection requires a read-only root, no privileges/capabilities,
  // and a private mount namespace. Validate the visible mount table inside it too.
  const mounts = fs.readFileSync('/proc/self/mountinfo', 'utf8');
  return (file, limit) => {
    assertImageMount(file, mounts);
    assert.equal(fs.realpathSync(file), file, 'Installed artifact symlink refused');
    const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    try {
      const stat = fs.fstatSync(fd);
      assert(stat.isFile() && stat.nlink === 1 && stat.size > 0 && stat.size <= limit,
        'Unexpected installed file type or size');
      const bytes = Buffer.alloc(stat.size);
      for (let offset = 0; offset < bytes.length;) {
        const length = fs.readSync(fd, bytes, offset, bytes.length - offset, null);
        assert(length > 0, 'Incomplete installed artifact');
        offset += length;
      }
      return bytes;
    } finally {
      fs.closeSync(fd);
    }
  };
}

function verifiedDiagnosticModules(entries, readInstalled) {
  const modules = [];
  for (const entry of entries) {
    const bytes = readInstalled(entry.path, entry.size);
    assert.equal(bytes.length, entry.size, 'Diagnostic dependency size mismatch');
    assert.equal(hash(bytes), entry.sha256, 'Diagnostic dependency digest mismatch');
    if (entry.path.endsWith('/index.js')) modules.push(entry.path);
  }
  return modules;
}

async function run(root,session,inputSha,generator) {
  process.stderr.write('image fixture: identity\n');
  assert.equal(process.platform,'linux');assert.equal(process.arch,'arm64');
  assert.equal(process.getuid(),1000);assert.equal(process.getgid(),1000);
  assert(/^[0-9a-f]{32}$/.test(session.run_id)&&/^[0-9a-f]{64}$/.test(session.nonce)&&/^sha256:[0-9a-f]{64}$/.test(session.image_id));
  process.stderr.write('image fixture: policies\n');
  const policyPath=path.join(root,'deploy/wazuh/image-qualification/source.lock.json');
  const policy=JSON.parse(snapshot(policyPath,32768));
  const packaged=JSON.parse(snapshot(path.join(root,'deploy/wazuh/packaged-client/source.lock.json'),262144));
  process.stderr.write('image fixture: installed-node\n');
  const readInstalled = installedReader();
  assert.equal(fs.realpathSync(process.execPath),policy.node_path,'Only primary bundled executable allowed');
  assert.equal(hash(readInstalled(process.execPath,134217728)),policy.node_sha256,'Bundled executable mismatch');
  assert.equal(hash(readInstalled(policy.node_license_path,262144)),policy.node_license_sha256);
  process.stderr.write('image fixture: installed-client-and-dependencies\n');
  const selected={};
  for(const member of packaged.files) {
    const filename='/'+member.path,bytes=readInstalled(filename,filename===policy.client_path?65536:member.size);
    assert.equal(hash(bytes),filename===policy.client_path?policy.client_sha256:member.sha256,'Installed file mismatch');
    selected[filename]=bytes;
  }
  process.stderr.write('image fixture: fixture-inputs\n');
  const original=snapshot(path.join(root,'original/server-api-client.js'),65536);
  assert.equal(hash(original),packaged.compiled_patch.original_sha256);
  const corrected=selected[policy.client_path],cookie=selected['/'+packaged.compiled_patch.cookie_path];
  const materials=['trusted.pem','other.pem','good.pem','good.key','untrusted.pem','untrusted.key','wrongname.pem','wrongname.key'];
  const state=path.join(root,'state');
  const allowed=Object.keys(selected);
  if (session.scope === 'corrected-only') {
    allowed.push(...verifiedDiagnosticModules(policy.corrected_diagnostic_dependencies.files, readInstalled));
  }
  let emitted=false;
  try {
    process.stderr.write('image fixture: tls-harness\n');
    await main({correctedOnly:session.scope === 'corrected-only',nodeVersion:process.version,axiosVersion:'1.18.1',parentAxiosMetadataOnly:true,
      compilerName:'installed-image-javascript-no-compilation',compilerVersion:'not-applicable',
      claim:'derived image primary Linux Node and installed client TLS fixture only',
      argv:['--bundle',path.join(root,'bundle'),'--state-dir',state],
      axiosEntry:'/'+packaged.compiled_patch.axios_entry,allowedModules:allowed,nodePath:'',
      correctedModule:policy.client_path,readInstalled,opensslVersion:'Node OpenSSL '+process.versions.openssl,
      async prepareMaterials(destination) {
        for(const name of materials) fs.writeFileSync(path.join(destination,name),snapshot(path.join(root,'materials',name),16384),{mode:0o600,flag:'wx'});
      },
      async createCompiler() {
        fs.symlinkSync('/usr/share/wazuh-dashboard/node_modules',path.join(state,'node_modules'),'dir');
        return {metadata:{qualification_run_id:session.run_id,qualification_nonce:session.nonce,
          fixture_input_sha256:inputSha,image_id:session.image_id,node_executable_sha256:policy.node_sha256,
          node_license_sha256:policy.node_license_sha256,platform:process.platform,architecture:process.arch,
          uid:process.getuid(),gid:process.getgid(),installed_corrected_module:policy.client_path,
          packaged_corrected_sha256:hash(corrected),selected_files:Object.keys(selected).length,
          module_resolution_guard:true,parent_artifact_execution:false,dashboard_started:false,manager_started:false,
          bundled_linux_node_verified:true,wrapper_sha256:hash(snapshot(__filename,65536)),
          fixture_material_generator:generator,image_executed:true},
          async compile(_bytes,name){return(name==='cookie.ts'?cookie:name==='upstream-server-api-client.ts'?original:corrected).toString('utf8');}};
      },
      async onReport(report){emitted=true;process.stdout.write(JSON.stringify(report)+'\n');},
    });
  } catch(error) {
    if(!emitted&&fs.existsSync(path.join(state,'report.json'))){process.stdout.write(fs.readFileSync(path.join(state,'report.json')));emitted=true;}
    process.exitCode=1;
    if(!emitted)throw error;
  }
}
module.exports={run,assertImageMount,verifiedDiagnosticModules};
