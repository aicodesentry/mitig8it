// The internal GitHub operations are reachable only over gRPC. These tests run the real
// operations module behind the real gRPC handlers, with GitHub itself mocked, so the
// operation behavior and its gRPC status mapping are proven together.
jest.mock('axios');
jest.mock('../services/githubAppAuth', () => ({
  getInstallationToken: jest.fn(),
}));

const fs = require('fs');
const path = require('path');
const grpc = require('@grpc/grpc-js');
const axios = require('axios');
const githubAppAuth = require('../services/githubAppAuth');
const githubPb = require('../grpc/generated/github_pb');
const { fetchFileContents } = require('../services/githubInternalOperations');
const { githubService } = require('../github_grpc_server');
const { ensureInternalAuth } = require('../middleware/internalAuth');

function callGrpc(rpc, request) {
  return new Promise((resolve, reject) => {
    githubService[rpc]({ request, metadata: new grpc.Metadata() }, (error, response) => (
      error ? reject(error) : resolve(response)
    ));
  });
}

function createRes() {
  return {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(payload) {
      this.body = payload;
      return this;
    },
  };
}

describe('internal GitHub operations', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    githubAppAuth.getInstallationToken.mockResolvedValue('installation-token');
  });

  test('fetchFileContents returns decoded file contents', async () => {
    axios.mockResolvedValueOnce({
      data: 'const value = req.query.file;\nfs.readFile(value);\n',
    });

    const result = await fetchFileContents({
      repository_full_name: 'owner/repo',
      installation_id: 12345,
      ref: 'abc123',
      paths: ['src/app.js'],
    });

    expect(result.files).toEqual([
      {
        path: 'src/app.js',
        content: 'const value = req.query.file;\nfs.readFile(value);\n',
      },
    ]);
    expect(githubAppAuth.getInstallationToken).toHaveBeenCalledWith(12345);
  });

  test('the fetchFileContents gRPC handler returns the same decoded contents', async () => {
    axios.mockResolvedValueOnce({ data: 'const safe = true;\n' });

    const request = new githubPb.FetchFileContentsRequest();
    request.setRepositoryFullName('owner/repo');
    request.setInstallationId(12345);
    request.setRef('abc123');
    request.setPathsList(['src/app.js']);
    const response = await callGrpc('fetchFileContents', request);

    expect(response.getFilesList().map((file) => ({ path: file.getPath(), content: file.getContent() })))
      .toEqual([{ path: 'src/app.js', content: 'const safe = true;\n' }]);
    expect(githubAppAuth.getInstallationToken).toHaveBeenCalledWith(12345);
  });

  // The HTTP fallback is gone; the service must not grow it back.
  test('no internal HTTP route module exists', () => {
    expect(fs.existsSync(path.join(__dirname, '..', 'routes', 'internal.js'))).toBe(false);
  });
});

describe('remediation operations over gRPC', () => {
  const head = 'a'.repeat(40);
  const base = 'b'.repeat(40);
  const digest = 'd'.repeat(64);

  function envelope() {
    const message = new githubPb.RemediationEnvelope();
    message.setInstallationId(41);
    message.setRepositoryFullName('owner/repo');
    message.setActorLogin('developer');
    message.setPrNumber(9);
    message.setHeadSha(head);
    message.setBaseSha(base);
    message.setManifestDigest(digest);
    message.setActionId('action-identity-0001');
    message.setIdempotencyKey('idempotency-key-0001');
    return message;
  }

  // Every remediation RPC, with a request that passes payload validation so the call
  // reaches the authorization checks inside the operation. None of them writes to
  // repository contents: the App holds no write access to code.
  const remediationRequests = {
    snapshotRemediation: (withEnvelope) => {
      const request = new githubPb.RemediationSnapshotRequest();
      if (withEnvelope) request.setEnvelope(envelope());
      request.setFindingPathsList([]);
      return request;
    },
    createRemediationCheckRun: (withEnvelope) => {
      const request = new githubPb.RemediationCheckRunRequest();
      if (withEnvelope) request.setEnvelope(envelope());
      // The handler takes head_sha from the top-level field, as the api-service client
      // sends it, not from the envelope.
      request.setHeadSha(withEnvelope ? head : '');
      request.setExternalId('verification-0001');
      request.setConclusion('success');
      request.setTitle('Remediation verified');
      request.setSummary('Independent verification succeeded.');
      return request;
    },
    publishRemediationComment: (withEnvelope) => {
      const request = new githubPb.RemediationCommentRequest();
      if (withEnvelope) request.setEnvelope(envelope());
      request.setExternalId('report-0001');
      request.setBody('Applied 1 fix. Remaining open findings: 0.');
      return request;
    },
  };

  const remediationRpcs = Object.keys(remediationRequests);

  beforeEach(() => {
    jest.clearAllMocks();
    githubAppAuth.getInstallationToken.mockResolvedValue('installation-token');
  });

  test('the three remediation operations are each served over gRPC', () => {
    expect(remediationRpcs).toHaveLength(3);
    for (const rpc of remediationRpcs) {
      expect(typeof githubService[rpc]).toBe('function');
    }
  });

  test.each(remediationRpcs)('%s rejects a missing consent envelope as INVALID_ARGUMENT', async (rpc) => {
    axios.mockImplementation(async () => {
      throw new Error('No GitHub call may be made for an invalid envelope');
    });
    const error = await callGrpc(rpc, remediationRequests[rpc](false)).then(
      () => { throw new Error('expected a rejection'); },
      (rejection) => rejection
    );
    expect(error.code).toBe(grpc.status.INVALID_ARGUMENT);
    expect(error.metadata.get('x-operation-status')).toEqual(['400']);
    expect(axios).not.toHaveBeenCalled();
  });

  test.each(remediationRpcs)('%s maps a repository authorization failure to PERMISSION_DENIED', async (rpc) => {
    process.env.GITHUB_APP_ID = '123';
    axios.mockImplementation(async (request) => {
      if (request.url.endsWith('/repos/owner/repo')) return { data: { full_name: 'owner/repo' } };
      if (request.url.includes('/installation/repositories')) return { data: { repositories: [] } };
      throw new Error(`Unexpected request ${request.url}`);
    });
    const error = await callGrpc(rpc, remediationRequests[rpc](true)).then(
      () => { throw new Error('expected a rejection'); },
      (rejection) => rejection
    );
    expect(error.code).toBe(grpc.status.PERMISSION_DENIED);
    expect(error.metadata.get('x-operation-status')).toEqual(['403']);
    expect(error.message).toMatch(/not enabled for this installation/);
  });
});

// The HTTP internal secret guard still protects POST /webhooks/unregister.
describe('the HTTP internal secret guard', () => {
  const configuredSecret = process.env.GITHUB_SERVICE_INTERNAL_SECRET;

  afterAll(() => {
    if (configuredSecret === undefined) delete process.env.GITHUB_SERVICE_INTERNAL_SECRET;
    else process.env.GITHUB_SERVICE_INTERNAL_SECRET = configuredSecret;
  });

  test.each([
    ['a missing secret', undefined],
    ['an incorrect secret', 'wrong-internal-secret-value'],
  ])('rejects %s', (_label, provided) => {
    process.env.GITHUB_SERVICE_INTERNAL_SECRET = 'correct-internal-secret';
    const res = createRes();
    const next = jest.fn();
    ensureInternalAuth({ headers: provided ? { 'x-internal-secret': provided } : {} }, res, next);
    expect(res.statusCode).toBe(401);
    expect(next).not.toHaveBeenCalled();
  });

  test('refuses to serve when no secret is configured', () => {
    delete process.env.GITHUB_SERVICE_INTERNAL_SECRET;
    const res = createRes();
    const next = jest.fn();
    ensureInternalAuth({ headers: { 'x-internal-secret': 'anything' } }, res, next);
    expect(res.statusCode).toBe(500);
    expect(next).not.toHaveBeenCalled();
  });

  test('admits the configured secret', () => {
    process.env.GITHUB_SERVICE_INTERNAL_SECRET = 'correct-internal-secret';
    const next = jest.fn();
    ensureInternalAuth({ headers: { 'x-internal-secret': 'correct-internal-secret' } }, createRes(), next);
    expect(next).toHaveBeenCalledTimes(1);
  });
});
