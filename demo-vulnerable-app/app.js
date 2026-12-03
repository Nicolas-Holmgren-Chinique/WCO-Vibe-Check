import { moderate } from './moderate.js';

const form = document.querySelector('form');
const comments = document.querySelector('#comments');

form.addEventListener('submit', (event) => {
  event.preventDefault();
  moderate(form.comment.value);
  // Issue 6: the comment is inserted as HTML, so it can contain scripts.
  comments.innerHTML += '<li>' + form.comment.value + '</li>';
  form.reset();
});
