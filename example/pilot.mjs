import { Operations, operationId } from './operations.mjs';
const flow = new Operations('/pow/');
const submit = document.querySelector('#submit'),
  lookup = document.querySelector('#lookup');
const cancel = document.querySelector('#cancel'),
  output = document.querySelector('output');
const storage = 'o160-pilot-id';
let id = sessionStorage.getItem(storage);
function ready() {
  document.querySelector('code').textContent = id || '';
  submit.disabled = !!id;
  lookup.disabled = !id;
  cancel.disabled = true;
}
function stop() {
  flow.dispose();
}
addEventListener('pagehide', stop);
document.addEventListener('visibilitychange', () => {
  if (document.hidden) stop();
});
cancel.onclick = stop;
async function run(check) {
  submit.disabled = lookup.disabled = true;
  cancel.disabled = check;
  try {
    if (!id) {
      id = operationId();
      sessionStorage.setItem(storage, id);
    }
    output.textContent = check ? 'Checking the last request...' : 'Solving the challenge...';
    const state = check ? await flow.status(id) : (await flow.submit(id)).state;
    if (state === 'committed') {
      output.textContent = 'The counter went up by one.';
      sessionStorage.removeItem(storage);
      id = null;
    } else {
      output.textContent =
        state === 'pending'
          ? 'Select Resume to finish your request.'
          : 'No receipt was found for this request.';
    }
  } catch (e) {
    output.textContent = String(e);
  } finally {
    ready();
    if (id) {
      submit.textContent = 'Resume';
      submit.disabled = false;
    } else submit.textContent = 'Increment';
  }
}
submit.onclick = () => run(false);
lookup.onclick = () => run(true);
ready();
if (id) output.textContent = 'Check whether your last request went through before trying again.';
