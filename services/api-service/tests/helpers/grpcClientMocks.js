// Test double for the two internal gRPC clients the orchestrator calls. Every client
// method forwards to one shared jest.fn, `transport`, as
// transport(operation, payload, options). `operation` is the label the orchestrator
// dispatches on, for example '/internal/github/pulls/files' or '/analyze/pr/tier2', so a
// test routes replies by operation and asserts on the plain payload each RPC received.
// Analysis calls pass { timeout } as options; GitHub calls pass none.
//
// Wire it up before the orchestrator is required:
//   const mockGrpc = require('./helpers/grpcClientMocks');
//   jest.mock('../src/clients/githubGrpcClient', () => mockGrpc.githubModule);
//   jest.mock('../src/clients/analysisGrpcClient', () => mockGrpc.analysisModule);
// Binding the factory to a variable rather than requiring this file inside it keeps one
// `transport` even when the orchestrator is loaded under jest.isolateModules.

const transport = jest.fn();

const GITHUB_OPERATIONS = {
  fetchPullRequestFiles: '/internal/github/pulls/files',
  fetchFileContents: '/internal/github/files/content',
  submitPullRequestReview: '/internal/github/reviews/submit',
  postInlineComment: '/internal/github/comments/inline',
  retireInlineComments: '/internal/github/comments/retire',
  createCheckRun: '/internal/github/check-runs',
};

const ANALYSIS_OPERATIONS = {
  analyzePullRequest: '/analyze/pr',
  analyzeTier1: '/analyze/pr/tier1',
  analyzeTier2: '/analyze/pr/tier2',
  triageFindings: '/analyze/pr/tier3',
};

class GitHubGrpcClient {}
for (const [method, operation] of Object.entries(GITHUB_OPERATIONS)) {
  GitHubGrpcClient.prototype[method] = function forward(payload) {
    return transport(operation, payload);
  };
}

class AnalysisGrpcClient {}
for (const [method, operation] of Object.entries(ANALYSIS_OPERATIONS)) {
  AnalysisGrpcClient.prototype[method] = function forward(payload, timeout) {
    return transport(operation, payload, { timeout });
  };
}

// Calls whose operation contains `part`, in call order.
function callsTo(part) {
  return transport.mock.calls.filter(([operation]) => operation.includes(part));
}

module.exports = {
  transport,
  callsTo,
  githubModule: { GitHubGrpcClient },
  analysisModule: { AnalysisGrpcClient },
};
