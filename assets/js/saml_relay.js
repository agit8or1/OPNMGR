// SAML sign-in, second step (saml_acs.php): post the IdP's response back to this site as a same-site request, so the
// browser sends its session cookie with it. Without JavaScript the page's Continue button does the same.
(function () {
  'use strict';
  var form = document.getElementById('saml-relay');
  if (form) {
    form.submit();
  }
})();
