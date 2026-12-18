import { Operations, operationId } from './operations.mjs';

const flow = new Operations('/pow/');
const submit = document.querySelector('#submit');
const cancel = document.querySelector('#cancel');
const lookup = document.querySelector('#lookup');
const output = document.querySelector('output');
const storage = 'o160-pilot-id';
let id = sessionStorage.getItem(storage);

function ready() {
  submit.textContent = id ? 'Resume' : 'Increment';
  submit.disabled = false;
  lookup.hidden = !id;
  cancel.hidden = true;
}

async function run(check) {
  submit.disabled = true;
  lookup.hidden = true;
  cancel.hidden = check;
  output.textContent = check ? 'Checking status...' : 'Solving...';

  try {
    if (!id) {
      id = operationId();
      sessionStorage.setItem(storage, id);
    }
    const state = check ? await flow.status(id) : (await flow.submit(id)).state;
    if (state === 'committed') {
      sessionStorage.removeItem(storage);
      id = null;
      output.textContent = 'Counter increased by one.';
    } else {
      output.textContent = state === 'pending' ? 'Request pending.' : 'No receipt found.';
    }
  } catch (error) {
    output.textContent = error.name === 'AbortError' ? 'Stopped.' : error.message;
  } finally {
    ready();
  }
}

submit.onclick = () => run(false);
lookup.onclick = () => run(true);
cancel.onclick = () => flow.dispose();
addEventListener('pagehide', () => flow.dispose());
document.addEventListener('visibilitychange', () => {
  if (document.hidden) flow.dispose();
});

ready();
if (id) output.textContent = 'You have an unfinished request.';
