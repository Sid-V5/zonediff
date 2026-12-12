import React, { useEffect, useState } from 'react';
import { detectRuntimeSurface, type RuntimeSurface } from './api';
import { IssuePanelView } from './IssuePanelView';
import { ProjectPageView } from './ProjectPageView';

export const App: React.FC = () => {
  const [runtime, setRuntime] = useState<RuntimeSurface | null>(null);

  useEffect(() => {
    void detectRuntimeSurface().then(setRuntime);
  }, []);

  if (!runtime) {
    return (
      <div className="app-shell">
        <div className="panel">
          <div className="panel-body">Initializing ZoneDiff...</div>
        </div>
      </div>
    );
  }

  return runtime.surface === 'project' ? (
    <ProjectPageView isForge={runtime.isForge} projectKey={runtime.projectKey} />
  ) : (
    <IssuePanelView isForge={runtime.isForge} issueKey={runtime.issueKey} />
  );
};
