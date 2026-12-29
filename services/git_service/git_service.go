package git_service

type GitService interface {
	CloneByTag(repo string, tag string) (repoPath string, err error)
	CloneByBranch(repo string, Branch string) (repoPath string, err error)
	RemoveRepoPath(repoPath string) error
}
