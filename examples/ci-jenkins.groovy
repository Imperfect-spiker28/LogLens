pipeline {
  agent any
  stages {
    stage('LogLens') {
      steps { sh 'pip install -e . pytest && pytest -q' }
    }
  }
}
