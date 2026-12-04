const axios = require('axios');
const { GitHubGrpcClient } = require('../clients/githubGrpcClient');

// The deployed GitHub adapter runs only the gRPC listener, so the control plane picks
// its transport from INTERNAL_SERVICE_TRANSPORT exactly as prAnalysisOrchestrator does.
// Either path takes and returns the same plain objects, so no caller changes.
function useGrpcTransport() {
  return String(process.env.INTERNAL_SERVICE_TRANSPORT || '').toLowerCase() === 'grpc';
}

// The adapter's auth reads only x-internal-secret, so the shared secret travels in that
// header on the REST path; the gRPC client attaches the same secret as call metadata.
class GitHubRemediationClient {
  constructor({
    baseUrl = process.env.GITHUB_SERVICE_URL,
    secret = process.env.GITHUB_SERVICE_INTERNAL_SECRET,
    transport = useGrpcTransport() ? 'grpc' : 'rest',
    grpcClient = null,
  } = {}) {
    this.transport = transport;
    if (transport === 'grpc') {
      // The gRPC client reads its own target and shared secret, so the REST base
      // URL and secret are not required on this path.
      this.grpc = grpcClient || new GitHubGrpcClient(process.env.GITHUB_GRPC_URL);
      return;
    }
    if (!baseUrl || !secret) throw new Error('GitHub remediation dependency is not configured');
    this.client = axios.create({
      baseURL: baseUrl.replace(/\/$/, ''),
      timeout: Number(process.env.GITHUB_REMEDIATION_TIMEOUT_MS || 30000),
      headers: { 'x-internal-secret': secret, 'Content-Type': 'application/json' },
    });
  }
  async post(path, payload) {
    const response = await this.client.post(path, payload);
    return response.data;
  }
  // One dispatcher for both transports: the gRPC method name is the only difference.
  async call(path, rpc, payload) {
    if (this.transport === 'grpc') return this.grpc[rpc](payload);
    return this.post(path, payload);
  }
  async snapshot(payload) { return this.call('/internal/github/remediation/snapshot', 'snapshotRemediation', payload); }
  async createCheckRun(payload) { return this.call('/internal/github/remediation/check-run', 'createRemediationCheckRun', payload); }
  // One residual report comment per action, updated in place when it already exists.
  async publishComment(payload) { return this.call('/internal/github/remediation/comment', 'publishRemediationComment', payload); }
  // Verified fix sections under this app's own inline finding comments, one per
  // candidate and finding, each updated in place by its candidate marker.
  async publishFindingFixSections(payload) { return this.call('/internal/github/remediation/finding-fixes', 'publishFindingFixSections', payload); }
}
module.exports = { GitHubRemediationClient, __private: { useGrpcTransport } };
