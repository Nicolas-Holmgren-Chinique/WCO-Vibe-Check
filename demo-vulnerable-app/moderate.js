// Issue 7: this (fake) key ends up in the JavaScript that every visitor downloads.
const claudeKey = 'sk-ant-FAKE-vibecheck-demo-000000000000';

export function moderate(comment) {
  return fetch('/api/moderate', { method: 'POST', headers: { 'x-api-key': claudeKey }, body: comment });
}
