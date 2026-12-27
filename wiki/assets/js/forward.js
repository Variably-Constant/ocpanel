// Opens the page that a forwarding page names, with the query and the heading
// of the old address.
location.replace(document.currentScript.dataset.to + location.search + location.hash);
