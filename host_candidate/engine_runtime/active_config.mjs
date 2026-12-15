// Only the selected web profile manifest and its two optional v138 patch files
// are sent before the sealed module tree. The original CLI may write a root
// cordis.yml into this private in-memory view without touching the live store.
const reportSummary = process.stdout.write.bind(process.stdout);
process.stdout.write = () => true;
process.stderr.write = () => true;

function receiveActiveProfile() {
  streamDeadline = process.hrtime.bigint() + 10_000_000_000n;
  if (exactBytes(8).toString('ascii') !== 'DSHACT01') fail('E_DSH_ACTIVE_PROFILE_VERSION');
  directories.add('/dsh-home/profiles');
  directories.add(PROFILE);
  for (const path of [PROFILE + '/package.json', PROFILE + '/cordis.patch.yml', '/dsh-home/cordis.patch.yml']) {
    const length = exactBytes(4).readInt32BE();
    if (length === -1 && !path.endsWith('/package.json')) continue;
    if (length < 0 || length > 262144) fail('E_DSH_ACTIVE_PROFILE_BOUND');
    profileFiles.set(path, exactBytes(length));
    profileBytes += length;
  }
}

async function reportActiveConfig(runCli) {
  let bytes = 0, lines = 0;
  // The renderer can include arbitrary model credentials, YAML scalars,
  // user-controlled labels or paths. Only bounded integer counts cross IPC.
  process.stdout.write = value => {
    if (typeof value !== 'string') fail('E_DSH_ACTIVE_RENDER_TYPE');
    bytes += Buffer.byteLength(value);
    if (bytes > 4194304) fail('E_DSH_ACTIVE_RENDER_BOUND');
    for (const char of value) if (char === '\n') lines++;
    return true;
  };
  process.stderr.write = () => true;
  await runCli();
  if (!bytes || !lines) fail('E_DSH_ACTIVE_RENDER_EMPTY');
  reportSummary('NEXT_ACTIVE_CONFIG ' + bytes + ' ' + lines + '\n');
}
