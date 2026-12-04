package service

import (
	"context"
	"path"
	"strings"
	"time"

	"secaudit/internal/models"
	"secaudit/internal/repository"
	"secaudit/internal/scanners/sca"
	"secaudit/internal/worker"
)

type ScanService struct {
	projects *repository.ProjectRepo
	scans    *repository.ScanRepo
	findings *repository.FindingRepo
	pool     *worker.Pool
}

func NewScanService(projects *repository.ProjectRepo, scans *repository.ScanRepo, findings *repository.FindingRepo) *ScanService {
	return &ScanService{
		projects: projects,
		scans:    scans,
		findings: findings,
		pool:     worker.NewPool(3),
	}
}

type StartScanInput struct {
	TargetSource string
	RepoURL      string
	Files        []models.CodeFile
}

func (s *ScanService) Start(ctx context.Context, userID, projectID string, in StartScanInput) (*models.ScanJob, error) {
	if _, err := s.projects.ByID(ctx, userID, projectID); err != nil {
		return nil, err
	}
	source := strings.TrimSpace(in.TargetSource)
	ref, err := normalizeTarget(source, in)
	if err != nil {
		return nil, err
	}

	scannerType := models.ScannerSCA
	job := &models.ScanJob{
		ProjectID:    projectID,
		ScannerType:  scannerType,
		TargetSource: source,
		TargetRef:    ref,
		Status:       models.ScanPending,
	}
	if err := s.scans.Create(ctx, job); err != nil {
		return nil, err
	}

	snapshot := *job
	files := append([]models.CodeFile(nil), in.Files...)
	s.pool.Go(func() { s.executeSCA(snapshot, files) })
	return job, nil
}

func (s *ScanService) List(ctx context.Context, userID, projectID string) ([]models.ScanJob, error) {
	if _, err := s.projects.ByID(ctx, userID, projectID); err != nil {
		return nil, err
	}
	items, err := s.scans.ListByProject(ctx, userID, projectID)
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []models.ScanJob{}
	}
	return items, nil
}

func (s *ScanService) Get(ctx context.Context, userID, scanID string) (*models.ScanJob, []models.Finding, error) {
	job, err := s.scans.ByID(ctx, userID, scanID)
	if err != nil {
		return nil, nil, err
	}
	findings, err := s.findings.ByScan(ctx, userID, scanID)
	if err != nil {
		return nil, nil, err
	}
	if findings == nil {
		findings = []models.Finding{}
	}
	return job, findings, nil
}

func (s *ScanService) UpdateFindingStatus(ctx context.Context, userID, findingID, status string) (*models.Finding, error) {
	switch status {
	case models.FindingOpen, models.FindingResolved, models.FindingFalsePositive:
	default:
		return nil, ErrInvalidInput
	}
	return s.findings.UpdateStatus(ctx, userID, findingID, status)
}

func normalizeTarget(source string, in StartScanInput) (string, error) {
	switch source {
	case models.TargetLockfile:
		if len(in.Files) != 1 {
			return "", ErrInvalidInput
		}
		file := in.Files[0]
		cleanName, err := cleanUploadName(file.Name)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(file.Content) == "" || len(file.Content) > 10_000_000 {
			return "", ErrInvalidInput
		}
		return cleanName, nil
	default:
		return "", ErrInvalidInput
	}
}

func cleanUploadName(name string) (string, error) {
	name = strings.TrimSpace(strings.ReplaceAll(name, "\\", "/"))
	if name == "" || strings.Contains(name, "..") || path.IsAbs(name) {
		return "", ErrInvalidInput
	}
	clean := path.Clean(name)
	if clean == "." || strings.HasPrefix(clean, "../") || clean == ".." {
		return "", ErrInvalidInput
	}
	return clean, nil
}

func (s *ScanService) executeSCA(job models.ScanJob, files []models.CodeFile) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	started := time.Now()
	if err := s.scans.MarkRunning(ctx, job.ID, started); err != nil {
		return
	}
	defer func() {
		if recover() != nil {
			s.fail(ctx, &job, started, "scan worker panicked")
		}
	}()

	if len(files) == 0 {
		s.fail(ctx, &job, started, "lockfile content is missing")
		return
	}

	deps, err := sca.ParsePackageLock(files[0].Content)
	if err != nil {
		s.fail(ctx, &job, started, err.Error())
		return
	}
	if len(deps) == 0 {
		s.fail(ctx, &job, started, "no npm dependencies found in lockfile")
		return
	}

	vulns, err := sca.ScanDependencies(ctx, deps)
	if err != nil {
		s.fail(ctx, &job, started, err.Error())
		return
	}

	var crit, high, med, low int
	stored := make([]models.Finding, 0, len(vulns))
	for _, v := range vulns {
		sev := normalizeFindingSeverity(v.Severity)
		switch sev {
		case models.SeverityCritical:
			crit++
		case models.SeverityHigh:
			high++
		case models.SeverityMedium:
			med++
		default:
			low++
		}

		ruleID := v.CVE
		if ruleID == "" {
			ruleID = v.AdvisoryID
		}

		remediation := "Обновите зависимость до безопасной версии."
		if v.FixedVersion != "" {
			remediation = "Обновите " + v.PackageName + " до версии " + v.FixedVersion + " или новее."
		}

		stored = append(stored, models.Finding{
			ScanJobID:         job.ID,
			ProjectID:         job.ProjectID,
			RuleID:            ruleID,
			Category:          "Dependency Vulnerability",
			Severity:          sev,
			Title:             v.Title,
			Description:       v.Description,
			FilePath:          files[0].Name,
			LineNumber:        0,
			CodeSnippet:       v.PackageName + "@" + v.PackageVersion,
			VulnerableLine:    v.PackageName + "@" + v.PackageVersion,
			RemediationAdvice: remediation,
			FixedCodeSnippet:  v.FixedVersion,
			PackageName:       v.PackageName,
			PackageVersion:    v.PackageVersion,
			AdvisoryID:        v.AdvisoryID,
			FixedVersion:      v.FixedVersion,
			Status:            models.FindingOpen,
		})
	}

	if err := s.findings.CreateBatch(ctx, stored); err != nil {
		s.fail(ctx, &job, started, err.Error())
		return
	}

	score := calcSecurityScore(crit, high, med, low)
	finished := time.Now()
	job.Status = models.ScanCompleted
	job.SecurityScore = score
	job.FilesScanned = len(deps)
	job.DurationMs = finished.Sub(started).Milliseconds()
	job.CriticalCount = crit
	job.HighCount = high
	job.MediumCount = med
	job.LowCount = low
	job.FinishedAt = &finished

	if err := s.scans.Finish(ctx, &job); err != nil {
		return
	}
	_ = s.projects.TouchScan(ctx, job.ProjectID, score, finished)
}

func (s *ScanService) fail(ctx context.Context, job *models.ScanJob, started time.Time, message string) {
	finished := time.Now()
	job.Status = models.ScanFailed
	job.ErrorMessage = message
	job.DurationMs = finished.Sub(started).Milliseconds()
	job.FinishedAt = &finished
	_ = s.scans.Finish(ctx, job)
}

func normalizeFindingSeverity(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case models.SeverityCritical:
		return models.SeverityCritical
	case models.SeverityHigh:
		return models.SeverityHigh
	case models.SeverityMedium:
		return models.SeverityMedium
	case models.SeverityLow:
		return models.SeverityLow
	default:
		return models.SeverityMedium
	}
}

func calcSecurityScore(crit, high, med, low int) int {
	penalty := crit*25 + high*12 + med*5 + low*2
	score := 100 - penalty
	if score < 0 {
		return 0
	}
	return score
}
