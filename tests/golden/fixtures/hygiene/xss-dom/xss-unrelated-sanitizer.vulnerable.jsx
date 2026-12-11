// Golden fixture: a sanitizer call somewhere ELSE in the file must NOT
// suppress the unsanitized sink (REG-025 — evidence-based, never blanket).
import DOMPurify from 'dompurify';

function Bad({ html }) {
  DOMPurify.sanitize(html); // unrelated — does not protect the sink below
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}
