// Counts and cancels native Basic challenges so a regression fails instead of
// hanging unattended. Successful acceptance requires zero challenges.
// Chrome rejects continueRequest with exactly this message when the page already
// cancelled the paused request (e.g. sign-out aborting an in-flight read). Such a
// request never reached the server, so it cannot hide a challenge.
export const CANCELLED_INTERCEPTION = 'cdpSession.send: Protocol error (Fetch.continueRequest): Invalid InterceptionId.'

export function createAuthMonitor(protocol, onPaused = () => {}) {
  let challenges = 0
  let failed = false
  let cancelled = 0
  protocol.on('Fetch.requestPaused', event => {
    try { onPaused(event) } catch { failed = true }
    void protocol.send('Fetch.continueRequest', { requestId: event.requestId }).catch(error => {
      if (error?.message === CANCELLED_INTERCEPTION) cancelled++
      else failed = true
    })
  })
  protocol.on('Fetch.authRequired', event => {
    challenges++
    void protocol.send('Fetch.continueWithAuth', { requestId: event.requestId,
      authChallengeResponse: { response: 'CancelAuth' } }).catch(() => { failed = true })
  })
  return {
    get challenges() { return challenges },
    get failed() { return failed },
    get cancelled() { return cancelled },
    clean: () => challenges === 0 && !failed,
  }
}
