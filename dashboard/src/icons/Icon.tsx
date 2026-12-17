import type { SVGProps } from 'react'
import TaskIcon from './TaskIcon'
import ApprovalIcon from './ApprovalIcon'
import PolicyIcon from './PolicyIcon'
import UpstreamIcon from './UpstreamIcon'
import AuditIcon from './AuditIcon'
import BenchmarkIcon from './BenchmarkIcon'
import DryRunIcon from './DryRunIcon'
import OpsIcon from './OpsIcon'
import HomeIcon from './HomeIcon'
import HistoryIcon from './HistoryIcon'
import BranchIcon from './BranchIcon'
import CheckCircleIcon from './CheckCircleIcon'
import FileTextIcon from './FileTextIcon'
import Share2Icon from './Share2Icon'
import EyeIcon from './EyeIcon'
import SettingsIcon from './SettingsIcon'
import BarChartIcon from './BarChartIcon'
import PlayIcon from './PlayIcon'

export interface IconProps {
  name?: string
  size?: number
  color?: string
  className?: string
  title?: string
  'aria-hidden'?: boolean | 'true' | 'false'
}

const ICONS: Record<string, React.ComponentType<SVGProps<SVGSVGElement>>> = {
  task: TaskIcon,
  approval: ApprovalIcon,
  policy: PolicyIcon,
  upstream: UpstreamIcon,
  audit: AuditIcon,
  benchmark: BenchmarkIcon,
  'dry-run': DryRunIcon,
  ops: OpsIcon,
  home: HomeIcon,
  history: HistoryIcon,
  branch: BranchIcon,
  checkCircle: CheckCircleIcon,
  fileText: FileTextIcon,
  share2: Share2Icon,
  eye: EyeIcon,
  settings: SettingsIcon,
  barChart: BarChartIcon,
  play: PlayIcon,
}

function Placeholder({ color = 'currentColor' }: SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="3" width="18" height="18" rx="2" ry="2" />
      <path d="M8 8l8 8M16 8l-8 8" />
    </svg>
  )
}

export default function Icon({
  name,
  size = 24,
  color = 'currentColor',
  className,
  title,
  'aria-hidden': ariaHidden,
}: IconProps) {
  const IconComp = name ? ICONS[name] : Placeholder
  return (
    <svg
      role={title ? 'img' : undefined}
      aria-label={title}
      aria-hidden={ariaHidden ?? (title ? undefined : true)}
      width={size}
      height={size}
      className={className}
    >
      <IconComp color={color} />
    </svg>
  )
}
