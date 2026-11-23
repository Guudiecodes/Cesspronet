Customer change-request approval update
1) If your folder is the project from before the plans/security update: Expand-Archive this zip, then copy files\* over the project.
2) If you already applied the plans/security update, DO NOT copy files\*. Use the patch instead:  git apply --3way approval.patch
No database migration: the change_requests table creates itself on first use.
