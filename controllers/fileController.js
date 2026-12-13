const AppError = require('../utils/AppError');
const { buildContentDisposition } = require('../utils/fileSafety');
const fileService = require('../services/fileService');
const { extractRequestContext } = require('../services/securityLogService');

function setDownloadHeaders(res, mimeType, originalName) {
  res.setHeader('Content-Type', mimeType);
  res.setHeader('Content-Disposition', buildContentDisposition(originalName));
  res.setHeader('X-Content-Type-Options', 'nosniff');
}

async function upload(req, res) {
  const description = req.body ? req.body.description : undefined;
  const file = await fileService.uploadFile({
    file: req.file,
    description,
    actor: req.user,
    context: extractRequestContext(req),
  });
  res.status(201).json({ file });
}

function list(req, res) {
  const files = fileService.listFiles(req.user);
  res.status(200).json({ files });
}

function search(req, res) {
  const files = fileService.searchFiles(req.query, req.user);
  res.status(200).json({ files });
}

function getById(req, res) {
  const file = fileService.getFileMetadata(
    Number(req.params.id),
    req.user,
    extractRequestContext(req)
  );
  res.status(200).json({ file });
}

async function download(req, res, next) {
  const { filePath, originalName, mimeType } = await fileService.getFileDownload(
    Number(req.params.id),
    req.user,
    extractRequestContext(req)
  );
  setDownloadHeaders(res, mimeType, originalName);
  res.sendFile(filePath, { dotfiles: 'deny' }, (err) => {
    if (err && !res.headersSent) {
      next(new AppError('File download failed', 500, 'DOWNLOAD_ERROR'));
    }
  });
}

function update(req, res) {
  const file = fileService.updateFileMetadata(
    Number(req.params.id),
    req.body,
    req.user,
    extractRequestContext(req)
  );
  res.status(200).json({ file });
}

async function remove(req, res) {
  await fileService.deleteFile(Number(req.params.id), req.user, extractRequestContext(req));
  res.status(200).json({ message: 'File deleted' });
}

module.exports = {
  upload,
  list,
  search,
  getById,
  download,
  update,
  remove,
};
