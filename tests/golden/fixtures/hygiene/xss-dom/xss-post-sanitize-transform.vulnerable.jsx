// Golden fixture: a post-sanitization transformation makes the attribute
// expression unsafe again — the rule must still fire (REG-025).
import DOMPurify from 'dompurify';

function Bad({ html, suffix }) {
  return (
    <div
      dangerouslySetInnerHTML={{
        __html: DOMPurify.sanitize(html) + suffix,
      }}
    />
  );
}
