// Graceful cleanup for the exact child object created by this runner.
// Python independently contains, terminates and verifies the entire owned tree.
function bounded(operation, timeoutMs) {
  let timer
  return Promise.race([operation, new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('Owned child shutdown timed out')), timeoutMs)
  })]).finally(() => clearTimeout(timer))
}

async function stopFrontend(frontend, timeoutMs) {
  if (frontend.exitCode !== null || frontend.signalCode != null) {
    if (frontend.exitCode !== 0) throw new Error('Owned frontend did not exit cleanly')
    return
  }
  await bounded(new Promise((resolve, reject) => {
    const exited = code => { detach(); if (code === 0) resolve(); else reject(new Error('Owned frontend shutdown failed')) }
    const failed = () => { detach(); reject(new Error('Owned frontend shutdown failed')) }
    const detach = () => { frontend.off('exit', exited); frontend.off('error', failed) }
    frontend.once('exit', exited)
    frontend.once('error', failed)
    try {
      frontend.send({ shutdown: true }, error => { if (error) failed() })
    } catch { failed() }
  }), timeoutMs)
}

export async function cleanup({ browser, frontend }, timeoutMs = 5000) {
  let failed = false
  try { if (browser) await bounded(browser.close(), timeoutMs) } catch { failed = true }
  // A browser failure must not skip the frontend cleanup attempt.
  try { await stopFrontend(frontend, timeoutMs) } catch { failed = true }
  if (failed) throw new Error('Browser/frontend cleanup could not be confirmed')
}
