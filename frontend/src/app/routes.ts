export const pages = [
  { path: '/', title: 'Dashboard', section: 'Workspace', description: 'A focused workspace for cases, evidence, and accountable custody.', kind: 'dashboard' },
  { path: '/login', title: 'Login', section: 'Access', description: 'Authentication will connect this workspace to your vault identity.', note: 'Login is not connected. No credentials are collected or stored in this foundation.', kind: 'login' },
  { path: '/cases', title: 'Investigation cases', section: 'Workspace', description: 'Organize evidence within the boundaries of an investigation.', note: 'Case discovery is not connected. No case records have been requested.', kind: 'cases' },
  { path: '/cases/new', title: 'Create case', section: 'Cases', description: 'Begin an investigation with an attributed case record.', note: 'Case creation is not connected. No information can be submitted.', kind: 'create' },
  { path: '/cases/:caseId', title: 'Case details', section: 'Cases', description: 'The investigation context for evidence and case access.', note: 'Case details are not connected. This route does not confirm that a case exists or that you have access.', kind: 'case' },
  { path: '/cases/:caseId/membership', title: 'Membership grant', section: 'Cases', description: 'Add case responsibility through an authorized manager.', note: 'Membership grants are not connected. The backend supports additive grants using a known user UUID; it does not expose a membership roster or removal API.', kind: 'membership' },
  { path: '/cases/:caseId/evidence', title: 'Evidence discovery', section: 'Evidence', description: 'Explore the immutable acquisition facts of published evidence.', note: 'Evidence discovery is not connected. No evidence records have been requested.', kind: 'evidenceList' },
  { path: '/cases/:caseId/evidence/upload', title: 'Evidence upload', section: 'Evidence', description: 'Acquire original bytes into an authorized investigation.', note: 'Evidence upload is not connected. No files can be selected, read, or transmitted.', kind: 'upload' },
  { path: '/cases/:caseId/evidence/:evidenceId', title: 'Evidence details', section: 'Evidence', description: 'Acquisition facts, integrity observations, and controlled retrieval.', note: 'Evidence details, verification, and download are not connected. READY is a publication state, not an integrity result.', kind: 'evidence' },
  { path: '/cases/:caseId/evidence/:evidenceId/custody', title: 'Chain of custody', section: 'Evidence', description: 'Accountable responsibility and the sequence of custody transitions.', note: 'Custody history and transfer actions are not connected. No history or transfer state is being displayed.', kind: 'custody' },
  { path: '/security', title: 'Security information', section: 'Workspace', description: 'Understand the boundaries of this interface and the vault.', kind: 'security' },
  { path: '*', title: 'Page not found', section: 'Navigation', description: 'This address does not match a frontend page.', note: 'Return to the dashboard or investigation cases to continue.', kind: 'notFound' },
] as const

export type PageDefinition = (typeof pages)[number]
