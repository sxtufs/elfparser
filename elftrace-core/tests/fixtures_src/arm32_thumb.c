/* Thumb-mode half of the armv7 fixture. `thumb_local` is hidden, so it is in
   neither .dynsym nor (after stripping) .symtab: the only way to learn that it
   is Thumb is to follow the `bl` from `thumb_entry`. `arm_entry` is ARM code
   reached through `blx`, which is how the walk learns the mode switch. */
extern int arm_entry(int x);

__attribute__((noinline, visibility("hidden"))) int thumb_local(int a) {
  return a * 5 - 2;
}

int thumb_entry(int x) {
  int s = 0;
  for (int i = 0; i < x; i++) s += thumb_local(i) + arm_entry(i);
  return s;
}
