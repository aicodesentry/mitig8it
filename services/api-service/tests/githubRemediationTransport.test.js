// The GitHub adapter serves only gRPC. The remediation client reaches it over gRPC and
// hands callers plain objects, with failures shaped as error.response.status, which is
// what remediationWorkflow reads.
const grpc = require('@grpc/grpc-js');
const githubPb = require('../src/grpc/generated/github_pb');

const { GitHubGrpcClient } = require('../src/clients/githubGrpcClient');
const { GitHubRemediationClient } = require('../src/services/githubRemediationClient');

const head = 'a'.repeat(40);
const base = 'b'.repeat(40);
const tree = 'c'.repeat(40);
const digest = 'd'.repeat(64);
const commit = 'e'.repeat(40);

const envelopeBody = {
  repository_full_name: 'owner/repo',
  actor_login: 'nebullii',
  installation_id: 41,
  pr_number: 9,
  head_sha: head,
  base_sha: base,
  action_id: 'action-identity-0001',
  idempotency_key: 'idempotency-key-0001',
  manifest_digest: digest,
};

// A stand-in for the generated stub: it records the proto request and replies with the
// prepared response, so request building and response reading are both exercised.
function stubGrpcClient(method, response, error = null) {
  const calls = [];
  const client = new GitHubGrpcClient('localhost:50051');
  client.client = {
    [method]: (request, metadata, options, callback) => {
      calls.push({ request, metadata, options });
      callback(error, response);
    },
  };
  return { client, calls };
}

function grpcError(code, { status, details = 'Remediation action is superseded' } = {}) {
  const error = Object.assign(new Error(details), { code, details });
  if (status) {
    error.metadata = new grpc.Metadata();
    error.metadata.set('x-operation-status', String(status));
  }
  return error;
}

beforeEach(() => {
  jest.clearAllMocks();
  process.env.GITHUB_SERVICE_INTERNAL_SECRET = 'internal-secret';
  process.env.GITHUB_GRPC_URL = 'localhost:50051';
});

afterEach(() => {
  delete process.env.GITHUB_SERVICE_INTERNAL_SECRET;
  delete process.env.GITHUB_GRPC_URL;
});

describe('remediation client delegation', () => {
  test('every remediation method delegates to the gRPC client', async () => {
    const grpcClient = {};
    // Only reads, comments and check runs remain. The App holds no write access to
    // repository contents, so there is no commit, merge or apply pre-flight method.
    const methods = [
      ['snapshot', 'snapshotRemediation'],
      ['createCheckRun', 'createRemediationCheckRun'],
      ['publishComment', 'publishRemediationComment'],
      ['publishFindingFixSections', 'publishFindingFixSections'],
    ];
    for (const [, rpc] of methods) grpcClient[rpc] = jest.fn(async () => ({ rpc }));

    const client = new GitHubRemediationClient({ grpcClient });
    for (const [method, rpc] of methods) {
      await expect(client[method](envelopeBody)).resolves.toEqual({ rpc });
      expect(grpcClient[rpc]).toHaveBeenCalledWith(envelopeBody);
    }
  });
});

describe('gRPC request and response mapping', () => {
  test('snapshot sends the envelope and finding paths and returns the plain snapshot shape', async () => {
    const response = new githubPb.RemediationSnapshotResponse();
    const file = new githubPb.RemediationSourceFile();
    file.setPath('services/accounts.js');
    file.setContent('const safe = true;\n');
    file.setSha(commit);
    response.setFilesList([file]);
    const entry = new githubPb.RemediationTreeEntry();
    entry.setPath('services/accounts.js');
    entry.setMode('100644');
    entry.setType('blob');
    entry.setSha(commit);
    response.setTreeEntriesList([entry]);
    response.setHeadTreeOid(tree);
    response.setHeadSha(head);
    response.setBaseSha(base);
    response.setOmittedSourcePathsList(['src/other.js']);
    const skippedSource = new githubPb.RemediationSkippedSource();
    skippedSource.setPath('TestVuln.cs');
    skippedSource.setCode('affected_source_missing');
    skippedSource.setMessage('The finding source is unsupported or missing from the immutable tree.');
    response.setSkippedList([skippedSource]);

    const { client, calls } = stubGrpcClient('snapshotRemediation', response);
    const result = await client.snapshotRemediation({ ...envelopeBody, finding_paths: ['services/accounts.js'] });

    const envelope = calls[0].request.getEnvelope();
    expect(envelope.getRepositoryFullName()).toBe('owner/repo');
    expect(envelope.getActorLogin()).toBe('nebullii');
    expect(envelope.getInstallationId()).toBe(41);
    expect(envelope.getPrNumber()).toBe(9);
    expect(envelope.getHeadSha()).toBe(head);
    expect(envelope.getBaseSha()).toBe(base);
    expect(envelope.getManifestDigest()).toBe(digest);
    expect(calls[0].request.getFindingPathsList()).toEqual(['services/accounts.js']);

    expect(result).toEqual({
      files: [{ path: 'services/accounts.js', content: 'const safe = true;\n', sha: commit }],
      tree_entries: [{ path: 'services/accounts.js', mode: '100644', type: 'blob', sha: commit }],
      head_tree_oid: tree,
      head_sha: head,
      base_sha: base,
      omitted_source_paths: ['src/other.js'],
      // A finding source the tree does not carry travels as a per-finding skip rather
      // than as an error, so the snapshot still returns the sources it does carry.
      skipped: [{ path: 'TestVuln.cs', code: 'affected_source_missing',
        message: 'The finding source is unsupported or missing from the immutable tree.' }],
    });
  });

});

describe('gRPC failures keep the error.response.status shape', () => {
  test.each([
    ['PERMISSION_DENIED', grpc.status.PERMISSION_DENIED, 403, 403],
    ['NOT_FOUND', grpc.status.NOT_FOUND, 404, 404],
    ['FAILED_PRECONDITION carrying 409', grpc.status.FAILED_PRECONDITION, 409, 409],
    ['FAILED_PRECONDITION carrying 422', grpc.status.FAILED_PRECONDITION, 422, 422],
    ['INVALID_ARGUMENT', grpc.status.INVALID_ARGUMENT, 400, 400],
  ])('%s becomes error.response.status %s', async (_name, code, status, expected) => {
    const { client } = stubGrpcClient('snapshotRemediation', null, grpcError(code, { status }));
    await expect(client.snapshotRemediation(envelopeBody)).rejects.toMatchObject({
      response: { status: expected },
      message: 'Remediation action is superseded',
    });
  });

  test('a FAILED_PRECONDITION without metadata still reads as 409', async () => {
    const { client } = stubGrpcClient('snapshotRemediation', null, grpcError(grpc.status.FAILED_PRECONDITION));
    await expect(client.snapshotRemediation(envelopeBody)).rejects.toMatchObject({ response: { status: 409 } });
  });

  test('transport faults stay retryable for remediationWorkflow', async () => {
    const unavailable = stubGrpcClient('snapshotRemediation', null, grpcError(grpc.status.UNAVAILABLE, { details: 'no connection' }));
    await expect(unavailable.client.snapshotRemediation(envelopeBody)).rejects.toMatchObject({
      code: 'ECONNREFUSED', response: { status: 502 },
    });
    const deadline = stubGrpcClient('snapshotRemediation', null, grpcError(grpc.status.DEADLINE_EXCEEDED, { details: 'deadline' }));
    await expect(deadline.client.snapshotRemediation(envelopeBody)).rejects.toMatchObject({
      code: 'ECONNABORTED', response: { status: 504 },
    });
  });
});

test('the remediation client returns the plain snapshot object callers consume', async () => {
  const expected = {
    files: [{ path: 'services/accounts.js', content: 'const safe = true;\n', sha: commit }],
    tree_entries: [{ path: 'services/accounts.js', mode: '100644', type: 'blob', sha: commit }],
    head_tree_oid: tree,
    head_sha: head,
    base_sha: base,
    omitted_source_paths: [],
    skipped: [{ path: 'TestVuln.cs', code: 'affected_source_missing',
      message: 'The finding source is unsupported or missing from the immutable tree.' }],
  };

  const response = new githubPb.RemediationSnapshotResponse();
  const file = new githubPb.RemediationSourceFile();
  file.setPath('services/accounts.js');
  file.setContent('const safe = true;\n');
  file.setSha(commit);
  response.setFilesList([file]);
  const entry = new githubPb.RemediationTreeEntry();
  entry.setPath('services/accounts.js');
  entry.setMode('100644');
  entry.setType('blob');
  entry.setSha(commit);
  response.setTreeEntriesList([entry]);
  response.setHeadTreeOid(tree);
  response.setHeadSha(head);
  response.setBaseSha(base);
  const skippedSource = new githubPb.RemediationSkippedSource();
  skippedSource.setPath('TestVuln.cs');
  skippedSource.setCode('affected_source_missing');
  skippedSource.setMessage('The finding source is unsupported or missing from the immutable tree.');
  response.setSkippedList([skippedSource]);

  const { client: grpcClient } = stubGrpcClient('snapshotRemediation', response);
  const grpcResult = await new GitHubRemediationClient({ grpcClient })
    .snapshot({ ...envelopeBody, finding_paths: ['services/accounts.js'] });

  expect(grpcResult).toEqual(expected);
});
