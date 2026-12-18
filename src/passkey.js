(() => {
  const form = document.getElementById('passkey');
  const button = form.querySelector('button');
  const status = form.querySelector('[role=status]');
  if (!window.PublicKeyCredential || !PublicKeyCredential.prototype.toJSON) return;
  const options = JSON.parse(form.dataset.options).publicKey;
  const create = form.getAttribute('action') === '/passkeys';
  const publicKey = create
    ? PublicKeyCredential.parseCreationOptionsFromJSON(options)
    : PublicKeyCredential.parseRequestOptionsFromJSON(options);
  form.addEventListener('submit', async event => {
    event.preventDefault();
    button.disabled = true;
    try {
      const key = create ? await navigator.credentials.create({ publicKey })
                         : await navigator.credentials.get({ publicKey });
      form.elements.assertion.value = JSON.stringify(key.toJSON());
      form.submit();
    } catch {
      status.textContent = 'Verification cancelled or unavailable. Reload to retry.';
    }
  });
  status.textContent = '';
  button.disabled = false;
})();
