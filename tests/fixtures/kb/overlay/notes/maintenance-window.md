# Maintenance window etiquette

Announce a rolling restart in the team channel before it starts.

Restart one broker at a time and wait until the under-replicated partition count is back to zero.

## After the restart

Confirm that producers and consumers have reconnected.
