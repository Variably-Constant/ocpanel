// The API page's explorer: Swagger UI, reading the OpenAPI description the
// card names. Requests go to this panel with the token entered under
// Authorize, which stays in this page only. Swagger UI's outside validator
// is off, so the page asks no other site for anything.
(() => {
  'use strict';
  const card = document.getElementById('api-explorer');
  if (!card || typeof SwaggerUIBundle !== 'function') return;
  SwaggerUIBundle({
    url: card.dataset.description,
    domNode: card,
    deepLinking: false,
    persistAuthorization: false,
    validatorUrl: null,
  });
})();
