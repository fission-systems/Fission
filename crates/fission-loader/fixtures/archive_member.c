/* Archive-member fixture: compiled twice into two objects that are archived
 * together, so a test can pick each member by name. See build_archives.sh. */
#ifdef SECOND_MEMBER
extern int first_member_add(int, int);
int second_member_twice(int x) { return first_member_add(x, x); }
#else
int first_member_add(int a, int b) { return a + b; }
#endif
