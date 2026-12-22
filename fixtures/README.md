# Local listener calibration

`create.sh` creates three disposable local checkouts with fixed synthetic history. It won't overwrite an existing path, load global Git configuration, contact a remote, or open anything on the network. The `project` and `project-linked` checkouts share their Git common directory but represent distinct roots; `unrelated` is a separate repository. `no-repository` has no Git metadata. No user worktrees or real service processes are used.

```sh
scratch=$(mktemp -d)
sh fixtures/create.sh "$scratch/fixture"
go test -run 'TestNativeFixture' -count=1 ./...
```

The test creates its **own** ephemeral TCP listeners on the literal loopback address `127.0.0.1`. A child listener reports its port over a pipe and exits when that pipe closes. Only a process started by the test may be stopped during fixture cleanup. A passed-open-socket control, when supported by the native adapter, demonstrates multiple owning processes without using a shared OS service or racing a port bind. The fixture never issues a request to an application listener or queries process command lines or environments.

The upstream [Git worktree documentation](https://git-scm.com/docs/git-worktree) explains why a common Git directory does not identify a single checkout. A working-directory snapshot is evidence about the listener, not a guarantee about the code or assets it is serving.
