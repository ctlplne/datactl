package awsaccount

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/efs"
	"github.com/aws/aws-sdk-go-v2/service/fsx"

	"github.com/ctlplne/datactl/internal/connector/cloudstore"
)

func listEFS(ctx context.Context, l *lister) error {
	c := efs.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *efs.Options) { o.BaseEndpoint = host("efs", l.region) })
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeFileSystems(ctx, &efs.DescribeFileSystemsInput{Marker: token, MaxItems: aws.Int32(100)})
		if err != nil {
			return nil, l.s.failed("elasticfilesystem:DescribeFileSystems", err)
		}
		for _, x := range limit(ctx, r.FileSystems) {
			id := aws.ToString(x.FileSystemId)
			name := aws.ToString(x.Name)
			if name == "" {
				name = id
			}
			// A file system is reached through addresses in a virtual network,
			// never from the internet.
			st := cloudstore.Store{ID: aws.ToString(x.FileSystemArn), Type: "efs_file_system", Category: "file", Name: name, Engine: "nfs",
				Encrypted: yesNo(aws.ToBool(x.Encrypted)), Key: aws.ToString(x.KmsKeyId), Created: aws.ToTime(x.CreationTime), Public: cloudstore.No,
				Tags: map[string]string{}, Extra: map[string]string{"file_system_id": id}}
			if x.SizeInBytes != nil {
				st.Size = x.SizeInBytes.Value
			}
			for _, t := range x.Tags {
				st.Tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
			}
			addEndpoint(&st, id+".efs."+l.region+".amazonaws.com", 2049)
			b, err := c.DescribeBackupPolicy(ctx, &efs.DescribeBackupPolicyInput{FileSystemId: &id})
			switch {
			case hasCode(err, "PolicyNotFound"):
				st.Backup, st.BackupNote = cloudstore.No, "automatic backups are off; AWS Backup holds no recovery point of it"
			case err != nil:
				st.Miss(reason(l.s.failed("elasticfilesystem:DescribeBackupPolicy", err)))
			case b.BackupPolicy != nil:
				st.Backup = yesNo(b.BackupPolicy.Status == "ENABLED" || b.BackupPolicy.Status == "ENABLING")
			}
			policy := ""
			p, err := c.DescribeFileSystemPolicy(ctx, &efs.DescribeFileSystemPolicyInput{FileSystemId: &id})
			switch {
			case hasCode(err, "PolicyNotFound"):
				// The default policy lets every client that reaches a mount
				// target read and write, without IAM.
				st.Extra["anonymous_in_network"] = "yes"
			case err != nil:
				st.Miss(reason(l.s.failed("elasticfilesystem:DescribeFileSystemPolicy", err)))
			default:
				policy = aws.ToString(p.Policy)
				resourcePolicy(&st, policy)
				if st.Public == cloudstore.Yes {
					st.Public, st.PublicReasons = cloudstore.No, nil
					st.Extra["anonymous_in_network"] = "yes"
				}
			}
			if err := l.store(ctx, st, policy); err != nil {
				return nil, err
			}
		}
		return r.NextMarker, nil
	})
	return err
}

// listFSx never keeps the whole answer: the description of an ONTAP file
// system has a field for an administrator password.
func listFSx(ctx context.Context, l *lister) error {
	c := fsx.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *fsx.Options) { o.BaseEndpoint = host("fsx", l.region) })
	var stores []*cloudstore.Store
	byID := map[string]*cloudstore.Store{}
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeFileSystems(ctx, &fsx.DescribeFileSystemsInput{NextToken: token, MaxResults: aws.Int32(50)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.FileSystems {
			id := aws.ToString(x.FileSystemId)
			st := &cloudstore.Store{ID: aws.ToString(x.ResourceARN), Type: "fsx_file_system", Category: "file", Name: id,
				Engine: string(x.FileSystemType), Size: int64(aws.ToInt32(x.StorageCapacity)) << 30, Created: aws.ToTime(x.CreationTime),
				Public: cloudstore.No, Key: aws.ToString(x.KmsKeyId), Encrypted: cloudstore.Unknown, Tags: map[string]string{}}
			if st.Key != "" {
				st.Encrypted = cloudstore.Yes
			}
			for _, t := range x.Tags {
				st.Tags[aws.ToString(t.Key)] = aws.ToString(t.Value)
				if aws.ToString(t.Key) == "Name" {
					st.Name = aws.ToString(t.Value)
				}
			}
			addEndpoint(st, aws.ToString(x.DNSName), 0)
			var days *int32
			switch {
			case x.WindowsConfiguration != nil:
				days = x.WindowsConfiguration.AutomaticBackupRetentionDays
			case x.LustreConfiguration != nil:
				days = x.LustreConfiguration.AutomaticBackupRetentionDays
			case x.OpenZFSConfiguration != nil:
				days = x.OpenZFSConfiguration.AutomaticBackupRetentionDays
			case x.OntapConfiguration != nil:
				days = x.OntapConfiguration.AutomaticBackupRetentionDays
			}
			if days != nil {
				backupDays(st, *days)
			}
			byID[id] = st
			if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
				return nil, cloudstore.ErrTooMany
			}
		}
		return r.NextToken, nil
	})
	if err != nil {
		return l.s.failed("fsx:DescribeFileSystems", err)
	}
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeBackups(ctx, &fsx.DescribeBackupsInput{NextToken: token, MaxResults: aws.Int32(50)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Backups {
			id := aws.ToString(x.BackupId)
			st := &cloudstore.Store{ID: aws.ToString(x.ResourceARN), Type: "fsx_backup", Category: "copy", Name: id, Key: aws.ToString(x.KmsKeyId),
				Encrypted: cloudstore.Unknown, Created: aws.ToTime(x.CreationTime), Public: cloudstore.No, Backup: cloudstore.Yes}
			if st.Key != "" {
				st.Encrypted = cloudstore.Yes
			}
			if x.FileSystem != nil {
				if o := byID[aws.ToString(x.FileSystem.FileSystemId)]; o != nil {
					st.CopyOf = o.ID
					o.Backup, o.BackupNote = cloudstore.Yes, ""
				}
			}
			if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
				return nil, cloudstore.ErrTooMany
			}
		}
		return r.NextToken, nil
	})
	backupErr := l.s.failed("fsx:DescribeBackups", err)
	for _, st := range stores {
		if err := l.store(ctx, *st); err != nil {
			return err
		}
	}
	return backupErr
}

func ec2Tags(list []ec2types.Tag) (map[string]string, string) {
	out, name := map[string]string{}, ""
	for _, t := range list {
		out[aws.ToString(t.Key)] = aws.ToString(t.Value)
		if aws.ToString(t.Key) == "Name" {
			name = aws.ToString(t.Value)
		}
	}
	return out, name
}

// listEBS reads volumes, the snapshots and the images of the account.
func listEBS(ctx context.Context, l *lister) error {
	c := ec2.NewFromConfig(l.s.sdk(l.a.aws, l.region), func(o *ec2.Options) { o.BaseEndpoint = host("ec2", l.region) })
	var stores []*cloudstore.Store
	volumes := map[string]*cloudstore.Store{}
	add := func(st *cloudstore.Store) error {
		if stores = append(stores, st); len(stores) > cloudstore.MaxStores {
			return cloudstore.ErrTooMany
		}
		return nil
	}
	err := pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{NextToken: token, MaxResults: aws.Int32(500)})
		if err != nil {
			return nil, err
		}
		for _, x := range r.Volumes {
			id := aws.ToString(x.VolumeId)
			tags, name := ec2Tags(x.Tags)
			if name == "" {
				name = id
			}
			st := &cloudstore.Store{ID: l.arn("ec2", "volume/"+id), Type: "ebs_volume", Category: "block", Name: name, Encrypted: yesNo(aws.ToBool(x.Encrypted)),
				Key: aws.ToString(x.KmsKeyId), Size: int64(aws.ToInt32(x.Size)) << 30, Created: aws.ToTime(x.CreateTime), Public: cloudstore.No,
				Backup: cloudstore.No, BackupNote: "no snapshot of this volume exists", Tags: tags,
				Extra: map[string]string{"attached": string(yesNo(len(x.Attachments) > 0))}}
			volumes[id] = st
			if err := add(st); err != nil {
				return nil, err
			}
		}
		return r.NextToken, nil
	})
	if err != nil {
		return l.s.failed("ec2:DescribeVolumes", err)
	}
	snapshots := map[string]*cloudstore.Store{}
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeSnapshots(ctx, &ec2.DescribeSnapshotsInput{NextToken: token, MaxResults: aws.Int32(1000), OwnerIds: []string{"self"}})
		if err != nil {
			return nil, err
		}
		for _, x := range limit(ctx, r.Snapshots) {
			id := aws.ToString(x.SnapshotId)
			tags, name := ec2Tags(x.Tags)
			if name == "" {
				name = id
			}
			st := &cloudstore.Store{ID: l.arn("ec2", "snapshot/"+id), Type: "ebs_snapshot", Category: "copy", Name: name, Encrypted: yesNo(aws.ToBool(x.Encrypted)),
				Key: aws.ToString(x.KmsKeyId), Size: int64(aws.ToInt32(x.VolumeSize)) << 30, Created: aws.ToTime(x.StartTime), Public: cloudstore.No,
				Backup: cloudstore.Yes, Tags: tags}
			a, err := c.DescribeSnapshotAttribute(ctx, &ec2.DescribeSnapshotAttributeInput{SnapshotId: x.SnapshotId, Attribute: ec2types.SnapshotAttributeNameCreateVolumePermission})
			if err != nil {
				st.Miss(reason(l.s.failed("ec2:DescribeSnapshotAttribute", err)))
				st.Public = cloudstore.Unknown
			} else {
				for _, p := range a.CreateVolumePermissions {
					if p.Group == "all" {
						st.Expose("the snapshot is public: every AWS account can create a volume from it")
					}
					st.Share(aws.ToString(p.UserId))
				}
			}
			if v := volumes[aws.ToString(x.VolumeId)]; v != nil {
				st.CopyOf = v.ID
				v.Backup, v.BackupNote = cloudstore.Yes, ""
				for _, acct := range st.SharedWith {
					v.Share(acct)
				}
				if st.Public == cloudstore.Yes {
					v.Extra["public_copy"] = "yes"
				}
			}
			snapshots[id] = st
			if err := add(st); err != nil {
				return nil, err
			}
		}
		return r.NextToken, nil
	})
	snapshotErr := l.s.failed("ec2:DescribeSnapshots", err)
	err = pages(ctx, func(token *string) (*string, error) {
		r, err := c.DescribeImages(ctx, &ec2.DescribeImagesInput{NextToken: token, MaxResults: aws.Int32(1000), Owners: []string{"self"}})
		if err != nil {
			return nil, err
		}
		for _, x := range limit(ctx, r.Images) {
			id := aws.ToString(x.ImageId)
			tags, _ := ec2Tags(x.Tags)
			name := aws.ToString(x.Name)
			if name == "" {
				name = id
			}
			st := &cloudstore.Store{ID: l.arn("ec2", "image/"+id), Type: "ami", Category: "copy", Name: name, Public: yesNo(aws.ToBool(x.Public)),
				Encrypted: cloudstore.Unknown, Backup: cloudstore.Yes, Tags: tags}
			a, err := c.DescribeImageAttribute(ctx, &ec2.DescribeImageAttributeInput{ImageId: x.ImageId, Attribute: ec2types.ImageAttributeNameLaunchPermission})
			if err != nil {
				st.Miss(reason(l.s.failed("ec2:DescribeImageAttribute", err)))
				if st.Public != cloudstore.Yes {
					st.Public = cloudstore.Unknown
				}
			} else {
				for _, p := range a.LaunchPermissions {
					st.Share(aws.ToString(p.UserId))
					st.Share(aws.ToString(p.OrganizationArn))
					st.Share(aws.ToString(p.OrganizationalUnitArn))
				}
			}
			if aws.ToBool(x.Public) {
				st.Public = ""
				st.Expose("the image is public: every AWS account can start it and read its disks")
			}
			encrypted, disks := true, 0
			for _, m := range x.BlockDeviceMappings {
				if m.Ebs == nil {
					continue
				}
				disks++
				encrypted = encrypted && aws.ToBool(m.Ebs.Encrypted)
				if s := snapshots[aws.ToString(m.Ebs.SnapshotId)]; s != nil && st.Public == cloudstore.Yes {
					s.Extra = map[string]string{"in_public_image": "yes"}
				}
			}
			if disks > 0 {
				st.Encrypted = yesNo(encrypted)
			}
			if err := add(st); err != nil {
				return nil, err
			}
		}
		return r.NextToken, nil
	})
	imageErr := l.s.failed("ec2:DescribeImages", err)
	for _, st := range stores {
		if snapshotErr != nil && st.Type == "ebs_volume" {
			st.Backup, st.BackupNote = cloudstore.Unknown, "snapshots could not be listed"
			st.Miss(reason(snapshotErr))
		}
		if err := l.store(ctx, *st); err != nil {
			return err
		}
	}
	return firstError(snapshotErr, imageErr)
}
