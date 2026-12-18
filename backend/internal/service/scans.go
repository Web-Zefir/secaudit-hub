package service

import (
	"context"
	"fmt"
	"log"
	"os"
	"path"
	"strings"
	"time"

	"secaudit/internal/models"
	"secaudit/internal/repository"
	"secaudit/internal/scanners/iac"
	"secaudit/internal/scanners/sast"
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
	ScannerType  string
	TargetSource string
	RepoURL      string
	Language     string
	Files        []models.CodeFile
}

func (s *ScanService) Start(ctx context.Context, userID, projectID string, in StartScanInput) (*models.ScanJob, error) {
	if _, err := s.projects.ByID(ctx, userID, projectID); err != nil {
		return nil, err
	}
	mode, err := normalizeScannerType(in.ScannerType)
	if err != nil {
		return nil, err
	}
	source := strings.TrimSpace(in.TargetSource)
	ref, err := normalizeTarget(source, mode, in)
	if err != nil {
		return nil, err
	}
	lang := ""
	if mode == models.ScannerSAST || mode == models.ScannerFull {
		lang = sast.NormalizeLang(in.Language)
	}

	job := &models.ScanJob{
		ProjectID:    projectID,
		ScannerType:  mode,
		TargetSource: source,
		TargetRef:    ref,
		Language:     lang,
		Status:       models.ScanPending,
	}
	if err := s.scans.Create(ctx, job); err != nil {
		return nil, err
	}

	snapshot := *job
	files := append([]models.CodeFile(nil), in.Files...)
	repoURL := strings.TrimSpace(in.RepoURL)
	s.pool.Go(func() { s.executeScan(snapshot, files, repoURL) })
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

func normalizeScannerType(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", models.ScannerSCA:
		return models.ScannerSCA, nil
	case models.ScannerIaC:
		return models.ScannerIaC, nil
	case models.ScannerSAST:
		return models.ScannerSAST, nil
	case models.ScannerFull:
		return models.ScannerFull, nil
	default:
		return "", fmt.Errorf("%w: unknown scanner mode", ErrInvalidInput)
	}
}

func normalizeTarget(source, mode string, in StartScanInput) (string, error) {
	switch source {
	case models.TargetLockfile, models.TargetCustom:
		if len(in.Files) == 0 || len(in.Files) > 40 {
			return "", fmt.Errorf("%w: upload at least one file", ErrInvalidInput)
		}
		names := make([]string, 0, len(in.Files))
		for _, file := range in.Files {
			cleanName, err := cleanUploadName(file.Name)
			if err != nil {
				return "", err
			}
			if strings.TrimSpace(file.Content) == "" || len(file.Content) > 10_000_000 {
				return "", fmt.Errorf("%w: file is empty or too large", ErrInvalidInput)
			}
			if mode == models.ScannerIaC && !iac.IsIaCName(cleanName) {
				return "", fmt.Errorf("%w: для IaC нужны Dockerfile, compose YAML или .sh/.bash", ErrInvalidInput)
			}
			if mode == models.ScannerSAST && !sast.IsSourceName(cleanName) {
				return "", fmt.Errorf("%w: для SAST нужны .js/.ts/.go/.py", ErrInvalidInput)
			}
			if mode == models.ScannerSCA && source == models.TargetLockfile {
				base := path.Base(cleanName)
				if base != "package-lock.json" && !strings.HasSuffix(base, "package-lock.json") {
					return "", fmt.Errorf("%w: need package-lock.json", ErrInvalidInput)
				}
			}
			names = append(names, cleanName)
		}
		return strings.Join(names, ", "), nil
	case models.TargetGit:
		if err := sca.ValidateGitURL(in.RepoURL); err != nil {
			return "", fmt.Errorf("%w: %s", ErrInvalidInput, err.Error())
		}
		return strings.TrimSpace(in.RepoURL), nil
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

type lockfileSource struct {
	Path    string
	Content string
}

type workspace struct {
	lockfiles []lockfileSource
	iacFiles  []iac.SourceFile
	sastFiles []sast.SourceFile
	cleanup   func()
}

func (s *ScanService) executeScan(job models.ScanJob, files []models.CodeFile, repoURL string) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	started := time.Now()
	if err := s.scans.MarkRunning(ctx, job.ID, started); err != nil {
		log.Printf("scan %s mark running: %v", job.ID, err)
		return
	}
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("scan %s panic: %v", job.ID, rec)
			s.fail(ctx, &job, started, "scan worker panicked")
		}
	}()

	ws, err := resolveWorkspace(ctx, job.TargetSource, job.ScannerType, job.Language, files, repoURL)
	if err != nil {
		s.fail(ctx, &job, started, err.Error())
		return
	}
	if ws.cleanup != nil {
		defer ws.cleanup()
	}

	var (
		crit, high, med, low int
		stored               []models.Finding
		filesScanned         int
		notes                []string
		ranSomething         bool
	)

	wantSCA := job.ScannerType == models.ScannerSCA || job.ScannerType == models.ScannerFull
	wantIaC := job.ScannerType == models.ScannerIaC || job.ScannerType == models.ScannerFull
	wantSAST := job.ScannerType == models.ScannerSAST || job.ScannerType == models.ScannerFull

	countSev := func(sev string) {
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
	}

	if wantSCA {
		if len(ws.lockfiles) == 0 {
			if job.ScannerType == models.ScannerSCA {
				s.fail(ctx, &job, started, "не найден package-lock.json для SCA")
				return
			}
			notes = append(notes, "SCA пропущен: package-lock.json не найден")
		} else {
			scaFindings, depCount, scaErr := runSCA(ctx, job, ws.lockfiles)
			if scaErr != nil {
				s.fail(ctx, &job, started, scaErr.Error())
				return
			}
			if depCount == 0 {
				if job.ScannerType == models.ScannerSCA {
					s.fail(ctx, &job, started, "в lock-файлах не найдено npm-зависимостей")
					return
				}
				notes = append(notes, "SCA: в lock-файлах нет npm-зависимостей")
			} else {
				ranSomething = true
				filesScanned += len(ws.lockfiles)
				for _, f := range scaFindings {
					countSev(f.Severity)
					stored = append(stored, f)
				}
			}
		}
	}

	if wantIaC {
		if len(ws.iacFiles) == 0 {
			if job.ScannerType == models.ScannerIaC {
				s.fail(ctx, &job, started, "не найдены Dockerfile, compose YAML или .sh/.bash для IaC")
				return
			}
			notes = append(notes, "IaC пропущен: Dockerfile/compose/.sh не найдены")
		} else {
			ranSomething = true
			filesScanned += len(ws.iacFiles)
			for _, hit := range iac.ScanFiles(ws.iacFiles) {
				sev := normalizeFindingSeverity(hit.Severity)
				countSev(sev)
				stored = append(stored, findingFromIaC(job, hit, sev))
			}
		}
	}

	if wantSAST {
		if len(ws.sastFiles) == 0 {
			if job.ScannerType == models.ScannerSAST {
				s.fail(ctx, &job, started, "не найдены исходники (.js/.ts/.go/.py) для SAST")
				return
			}
			notes = append(notes, "SAST пропущен: исходники не найдены")
		} else {
			ranSomething = true
			filesScanned += len(ws.sastFiles)
			lang := job.Language
			if lang == "" {
				lang = sast.LangAll
			}
			for _, hit := range sast.ScanFiles(ws.sastFiles, lang) {
				sev := normalizeFindingSeverity(hit.Severity)
				countSev(sev)
				stored = append(stored, findingFromSAST(job, hit, sev))
			}
		}
	}

	if !ranSomething {
		msg := "нет подходящих файлов для выбранного режима"
		if len(notes) > 0 {
			msg = strings.Join(notes, "; ")
		}
		s.fail(ctx, &job, started, msg)
		return
	}

	if err := s.findings.CreateBatch(ctx, stored); err != nil {
		s.fail(ctx, &job, started, err.Error())
		return
	}

	score := calcSecurityScore(crit, high, med, low)
	finished := time.Now()
	job.Status = models.ScanCompleted
	job.SecurityScore = score
	job.FilesScanned = filesScanned
	job.DurationMs = finished.Sub(started).Milliseconds()
	job.CriticalCount = crit
	job.HighCount = high
	job.MediumCount = med
	job.LowCount = low
	job.FinishedAt = &finished
	if len(notes) > 0 {
		job.ErrorMessage = strings.Join(notes, "; ")
	}

	if err := s.scans.Finish(ctx, &job); err != nil {
		return
	}
	_ = s.projects.TouchScan(ctx, job.ProjectID, score, finished)
}

func runSCA(ctx context.Context, job models.ScanJob, lockfiles []lockfileSource) ([]models.Finding, int, error) {
	stored := make([]models.Finding, 0)
	depCount := 0
	for _, lock := range lockfiles {
		deps, parseErr := sca.ParsePackageLock(lock.Content)
		if parseErr != nil {
			return nil, 0, parseErr
		}
		depCount += len(deps)
		if len(deps) == 0 {
			continue
		}
		vulns, scanErr := sca.ScanDependencies(ctx, deps)
		if scanErr != nil {
			return nil, 0, scanErr
		}
		for _, v := range vulns {
			sev := normalizeFindingSeverity(v.Severity)
			stored = append(stored, findingFromVuln(job, lock.Path, v, sev))
		}
	}
	return stored, depCount, nil
}

func resolveWorkspace(ctx context.Context, source, mode, lang string, files []models.CodeFile, repoURL string) (*workspace, error) {
	ws := &workspace{}
	switch source {
	case models.TargetLockfile, models.TargetCustom:
		for _, file := range files {
			name, err := cleanUploadName(file.Name)
			if err != nil {
				return nil, err
			}
			base := path.Base(name)
			isLock := base == "package-lock.json" || strings.HasSuffix(base, "package-lock.json")
			isIaC := iac.IsIaCName(name)
			isSAST := sast.IsSourceName(name)
			if (mode == models.ScannerSCA || mode == models.ScannerFull) && isLock {
				ws.lockfiles = append(ws.lockfiles, lockfileSource{Path: name, Content: file.Content})
			}
			if (mode == models.ScannerIaC || mode == models.ScannerFull) && isIaC {
				ws.iacFiles = append(ws.iacFiles, iac.SourceFile{Path: name, Content: file.Content})
			}
			if (mode == models.ScannerSAST || mode == models.ScannerFull) && isSAST {
				ws.sastFiles = append(ws.sastFiles, sast.SourceFile{Path: name, Content: file.Content})
			}
			if mode == models.ScannerSCA && !isLock {
				ws.lockfiles = append(ws.lockfiles, lockfileSource{Path: name, Content: file.Content})
			}
			if mode == models.ScannerIaC && !isIaC {
				return nil, fmt.Errorf("для IaC нужен Dockerfile, compose YAML или .sh/.bash")
			}
			if mode == models.ScannerSAST && !isSAST {
				return nil, fmt.Errorf("для SAST нужны .js/.jsx/.ts/.tsx/.go/.py")
			}
		}
		return ws, nil
	case models.TargetGit:
		dir, cleanup, err := sca.Clone(ctx, repoURL)
		if err != nil {
			if cleanup != nil {
				cleanup()
			}
			return nil, err
		}
		ws.cleanup = cleanup
		if mode == models.ScannerSCA || mode == models.ScannerFull {
			paths, findErr := sca.FindPackageLockFiles(dir)
			if findErr != nil {
				return nil, findErr
			}
			for _, p := range paths {
				body, readErr := os.ReadFile(p)
				if readErr != nil {
					return nil, readErr
				}
				ws.lockfiles = append(ws.lockfiles, lockfileSource{Path: pathRel(dir, p), Content: string(body)})
			}
		}
		if mode == models.ScannerIaC || mode == models.ScannerFull {
			iacFiles, findErr := iac.FindFiles(dir)
			if findErr != nil {
				return nil, findErr
			}
			ws.iacFiles = iacFiles
		}
		if mode == models.ScannerSAST || mode == models.ScannerFull {
			sastFiles, findErr := sast.FindFiles(dir, lang)
			if findErr != nil {
				return nil, findErr
			}
			ws.sastFiles = sastFiles
		}
		return ws, nil
	default:
		return nil, fmt.Errorf("unsupported target")
	}
}

func pathRel(root, file string) string {
	rel := strings.TrimPrefix(strings.ReplaceAll(file, "\\", "/"), strings.ReplaceAll(root, "\\", "/")+"/")
	if rel == "" || rel == file {
		return path.Base(file)
	}
	return rel
}

func findingFromVuln(job models.ScanJob, filePath string, v sca.Vulnerability, sev string) models.Finding {
	ruleID := v.CVE
	if ruleID == "" {
		ruleID = v.AdvisoryID
	}
	pkg := v.PackageName + "@" + v.PackageVersion
	advisoryURL := "https://osv.dev/vulnerability/" + v.AdvisoryID
	var remediation, fix string
	if v.FixedVersion != "" {
		fix = "npm install " + v.PackageName + "@" + v.FixedVersion
		remediation = "Обновите " + v.PackageName + " до версии " + v.FixedVersion + " или новее."
	} else {
		remediation = "В npm не указана исправленная версия для этой уязвимости. "
		if strings.EqualFold(v.PackageName, "xlsx") {
			remediation += "Пакет xlsx в npm заморожен; используйте актуальную сборку SheetJS с https://cdn.sheetjs.com/ или замените зависимость. "
		} else {
			remediation += "Проверьте advisory и рассмотрите замену/патч пакета. "
		}
		remediation += "Источник: " + advisoryURL
		fix = advisoryURL
	}
	title := v.Title
	if len(title) > 200 {
		title = title[:197] + "..."
	}
	return models.Finding{
		ScanJobID:         job.ID,
		ProjectID:         job.ProjectID,
		RuleID:            ruleID,
		Category:          "Зависимости",
		Severity:          sev,
		CvssScore:         v.CvssScore,
		Title:             title,
		Description:       v.Description,
		FilePath:          filePath,
		LineNumber:        0,
		CodeSnippet:       pkg,
		VulnerableLine:    pkg,
		RemediationAdvice: remediation,
		FixedCodeSnippet:  fix,
		PackageName:       v.PackageName,
		PackageVersion:    v.PackageVersion,
		AdvisoryID:        v.AdvisoryID,
		FixedVersion:      v.FixedVersion,
		Status:            models.FindingOpen,
	}
}

func findingFromIaC(job models.ScanJob, hit iac.Finding, sev string) models.Finding {
	title := hit.Title
	if len(title) > 200 {
		title = title[:197] + "..."
	}
	return models.Finding{
		ScanJobID:         job.ID,
		ProjectID:         job.ProjectID,
		RuleID:            hit.RuleID,
		Category:          hit.Category,
		Severity:          sev,
		Title:             title,
		Description:       hit.Description,
		FilePath:          hit.FilePath,
		LineNumber:        hit.LineNumber,
		CodeSnippet:       hit.CodeSnippet,
		VulnerableLine:    hit.VulnerableLine,
		RemediationAdvice: hit.RemediationAdvice,
		FixedCodeSnippet:  hit.FixedCodeSnippet,
		Status:            models.FindingOpen,
	}
}

func findingFromSAST(job models.ScanJob, hit sast.Finding, sev string) models.Finding {
	title := hit.Title
	if len(title) > 200 {
		title = title[:197] + "..."
	}
	return models.Finding{
		ScanJobID:         job.ID,
		ProjectID:         job.ProjectID,
		RuleID:            hit.RuleID,
		Category:          hit.Category,
		Severity:          sev,
		Title:             title,
		Description:       hit.Description,
		FilePath:          hit.FilePath,
		LineNumber:        hit.LineNumber,
		CodeSnippet:       hit.CodeSnippet,
		VulnerableLine:    hit.VulnerableLine,
		RemediationAdvice: hit.RemediationAdvice,
		FixedCodeSnippet:  hit.FixedCodeSnippet,
		Status:            models.FindingOpen,
	}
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
