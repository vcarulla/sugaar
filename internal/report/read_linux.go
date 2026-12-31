package report

import "context"

func (i *Report) read(ctx context.Context) error {
	i.linux(ctx)
	i.docker(ctx, newDocker(dockerSocket))
	return nil
}
