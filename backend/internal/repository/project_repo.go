package repository

import (
	"context"
	"errors"

	"gorm.io/gorm"

	"secaudit/internal/models"
)

type ProjectRepo struct{ db *gorm.DB }

func NewProjectRepo(db *gorm.DB) *ProjectRepo { return &ProjectRepo{db: db} }

func (r *ProjectRepo) Create(ctx context.Context, project *models.Project) error {
	return r.db.WithContext(ctx).Create(project).Error
}

func (r *ProjectRepo) ListByUser(ctx context.Context, userID string) ([]models.Project, error) {
	var items []models.Project
	err := r.db.WithContext(ctx).Where("user_id = ?", userID).Order("created_at desc").Find(&items).Error
	return items, err
}

func (r *ProjectRepo) ByID(ctx context.Context, userID, id string) (*models.Project, error) {
	var project models.Project
	err := r.db.WithContext(ctx).Where("id = ? AND user_id = ?", id, userID).First(&project).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return &project, err
}

func (r *ProjectRepo) SlugExists(ctx context.Context, userID, slug, exceptID string) (bool, error) {
	q := r.db.WithContext(ctx).Model(&models.Project{}).Where("user_id = ? AND slug = ?", userID, slug)
	if exceptID != "" {
		q = q.Where("id <> ?", exceptID)
	}
	var count int64
	err := q.Count(&count).Error
	return count > 0, err
}

func (r *ProjectRepo) UpdateName(ctx context.Context, userID, id, name, slug string) (*models.Project, error) {
	res := r.db.WithContext(ctx).Model(&models.Project{}).
		Where("id = ? AND user_id = ?", id, userID).
		Updates(map[string]any{"name": name, "slug": slug})
	if res.Error != nil {
		return nil, res.Error
	}
	if res.RowsAffected == 0 {
		return nil, ErrNotFound
	}
	return r.ByID(ctx, userID, id)
}

func (r *ProjectRepo) TouchScan(ctx context.Context, id string, score int, at interface{}) error {
	return r.db.WithContext(ctx).Model(&models.Project{}).Where("id = ?", id).Updates(map[string]interface{}{
		"last_security_score": score,
		"last_scan_at":        at,
	}).Error
}

func (r *ProjectRepo) Delete(ctx context.Context, userID, id string) error {
	return r.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var project models.Project
		if err := tx.Where("id = ? AND user_id = ?", id, userID).First(&project).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return err
		}
		if err := tx.Where("project_id = ?", id).Delete(&models.Finding{}).Error; err != nil {
			return err
		}
		if err := tx.Where("project_id = ?", id).Delete(&models.ScanJob{}).Error; err != nil {
			return err
		}
		if err := tx.Where("id = ? AND user_id = ?", id, userID).Delete(&models.Project{}).Error; err != nil {
			return err
		}
		return nil
	})
}
