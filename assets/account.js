const form = document.getElementById('form');
const msg = document.getElementById('message');

form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = form.querySelector('button');
    button.disabled = true;
    msg.style.display = 'none';
    try {
        const fields = Object.fromEntries(new FormData(form));
        const response = await fetch('/api/password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(fields),
        });
        const data = await response.json();
        if (!response.ok) throw new Error(data.error || 'Não foi possível concluir.');
        msg.textContent = 'Senha alterada. As outras sessões foram encerradas.';
        msg.style.display = 'block';
        form.reset();
    } catch (error) {
        msg.textContent = error.message;
        msg.style.display = 'block';
    } finally {
        button.disabled = false;
    }
});
