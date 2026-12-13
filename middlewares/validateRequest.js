/**
 * Runs a body validator function before passing control to the route handler.
 */
function validateBody(validatorFn) {
  return (req, res, next) => {
    validatorFn(req.body);
    next();
  };
}

module.exports = {
  validateBody,
};
