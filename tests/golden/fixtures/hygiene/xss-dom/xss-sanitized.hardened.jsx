// Golden fixture: a DIRECT sanitizer call at the sink is the security control —
// the hygiene rule must recognize it and stay silent (REG-025).
import DOMPurify from 'dompurify';

function Safe({ html, className }) {
  return (
    <div className={className} dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
  );
}

function SafeMultiLine({ html }) {
  return (
    <section
      className="prose"
      dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }}
    />
  );
}
