// Read-only, independent of the selected profile. Stream so a multi-GB
// verification can show progress without a browser-imposed request timeout.
(() => {
    const el = id => document.getElementById(id);
    let active;
    el('cancelCompare').addEventListener('click', () => active?.abort());
    el('compareForm').addEventListener('submit', async event => {
        event.preventDefault();
        const path = el('comparePath').value.trim();
        if (active || !path) return;
        active = new AbortController();
        const report = el('compareReport');
        report.hidden = false; report.replaceChildren();
        el('compareBtn').disabled = true; el('comparePath').disabled = true; el('cancelCompare').hidden = false;
        el('compareStatus').textContent = 'Checking saved files…';
        try {
            const reply = await fetch('/api/app-sweep/inspect', {method:'POST', cache:'no-store',
                headers:{'Content-Type':'application/json'}, body:JSON.stringify({path}), signal:active.signal});
            if (!reply.ok) throw new Error((await reply.json()).error || 'HTTP ' + reply.status);
            const reader = reply.body.getReader(), decoder = new TextDecoder();
            for (;;) {
                const {value,done} = await reader.read();
                if (done) {report.append(decoder.decode()); break;}
                report.append(decoder.decode(value,{stream:true}));
            }
            el('compareStatus').textContent = 'See inspection results below.';
        } catch (err) {
            el('compareStatus').textContent = active.signal.aborted ? 'Comparison cancelled. No files changed.' : 'Comparison failed: ' + err.message;
        } finally {
            active = null; el('compareBtn').disabled = false; el('comparePath').disabled = false; el('cancelCompare').hidden = true;
        }
    });
})();
