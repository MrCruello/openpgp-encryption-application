// Runs the slow work outside the page, so that the page stays responsive.
import * as pgp from './pgp.js';

self.onmessage = async ({ data: { id, action, input } }) => {
  try {
    self.postMessage({ id, result: await pgp[action](input) });
  } catch (e) {
    const message = e instanceof pgp.PgpAppError ? e.message
      : /memory|allocation/i.test(e.message) ? 'There is not enough memory for this.'
        : `Unexpected problem: ${e.message}`;
    self.postMessage({ id, error: message, kind: e.kind || 'UNEXPECTED' });
  }
};
