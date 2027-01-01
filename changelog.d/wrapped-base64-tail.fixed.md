- The short last line of a base64 secret that is wrapped into lines of 64 characters or more was left in clear when
  nothing named the secret. It is now a `high-entropy` finding of its own when it looks like the end of the
  base64 before it. The shortest ones are still missed; erk stays a best effort, not a guarantee.
